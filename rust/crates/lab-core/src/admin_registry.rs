//! Closed administrative ECR publication over the original execution ledger.
//! The core never creates a sender or a physical cost/source qualification.
//! AdministrativeCoreContext selects a pure generation/producer domain only;
//! physical authority and fresh send capability belong to the qualified Store.
use crate::{activation as a, execution as ex, reserved_paid as paid, *};
use lab_accounting::{self as accounting, Money};
#[path = "admin_registry_correction.rs"]
mod correction;
pub use correction::retirement_key;
#[path = "admin_registry_reconciliation.rs"]
mod reconciliation;
pub use reconciliation::{reconciliation_ids, CORRECTED_UNKNOWN};
pub use reconciliation::check_publication_lineage;
pub(crate) use correction::check_retired_original;

pub const PROFILE: &str = "administrative_ecr_cached_publication_v1";
pub const OCI_PROFILE: &str = "administrative_ecr_oci_archive_publication_v2";
pub const SOURCE: &str = "qualified_canonical_admin_registry_v1";
pub const FIXTURE_SOURCE: &str = "admin_registry_test_fixture_v1";
pub const ACCOUNT: &str = "005535963664";
pub const REGION: &str = "us-east-2";
pub const REPOSITORY: &str = "research-lab-alpha-worker";

/// Pure reducer context, NOT Store-lock, daemon-mode, source or send authority.
/// The Store must supply separately verified evidence and its own opaque runtime
/// capability before committing these transitions or permitting any effect.
pub struct AdministrativeCoreContext { generation: String, fixture: bool }
impl AdministrativeCoreContext {
    pub fn production(generation:String)->Result<Self,LabError>{
        validate_id(&generation)?;Ok(Self{generation,fixture:false})
    }
}
#[cfg(test)]
impl AdministrativeCoreContext {
    pub fn test_fixture(generation: String) -> Result<Self, LabError> {
        validate_id(&generation)?; Ok(Self { generation, fixture: true })
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub account_id: String, pub region: String, pub repository: String,
    pub platform: String, pub local_image_id: String, pub manifest_digest: String,
    pub config_digest: String, pub destination_tag: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Declaration {
    pub schema_version: u32, pub profile: String, pub owner_id: String,
    pub implementation_directive: remote::ObjectRef, pub target: Target,
    pub image_qualification_sha256: String, pub sender_source_sha256: String,
    pub permission_sha256: String, pub token_enrollment_sha256: String,
    pub token_principal_sha256: String, pub token_expiry_unix_seconds: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub enrollment_id: String, pub declaration: Declaration,
    pub sender_config_sha256: String, pub cost_policy_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Instrument {
    pub schema_version: u32, pub profile: String, pub purpose: Binding,
    pub timeout_seconds: u32, pub maximum_request_bytes: u64, pub maximum_response_bytes: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request { pub schema_version: u32, pub declaration: Declaration }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerData {
    pub owner_id: String, pub generation: String, pub implementation_directive: remote::ObjectRef,
    pub producer_profile: String, pub origin: remote::ObjectRef,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AdministrativeScopeDocument {
    pub schema_version: u32, pub profile: String, pub owner_id: String,
    pub implementation_directive: remote::ObjectRef, pub budget_id: String,
    pub enrollment_id: String, pub entry: ex::ScopeEntry,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ScopeData { pub scope_id: String, pub scope_sha256: String, pub document: AdministrativeScopeDocument }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub observation_id: String, pub execution_id: String, pub attempt_id: String,
    pub worker_id: String, pub consumption_command_id: String, pub request_sha256: String,
    pub enrollment_id: String, pub receipt: remote::ObjectRef, pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub read_id: Option<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome { Pending, Unknown, Refused, Failed, Published }
/// Read-only routing classification, never an admission or dispatch permit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdministrativeFamily { ScopeAdmit, Submit, Claim, ConsumeStart, Observe, ReadAdmit, Enroll, Revoke, RetirePartial }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReadData {
    pub read_id: String, pub execution_id: String, pub attempt_id: String, pub worker_id: String,
    pub consumption_command_id: String, pub request_sha256: String, pub enrollment_id: String,
    pub original_observation_id: String, pub original_receipt: remote::ObjectRef,
    pub maximum_response_bytes: u64, pub timeout_seconds: u32,
    pub observation_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum Evidence {
    Scope { scope_sha256: String, document: AdministrativeScopeDocument, owner: OwnerData, effect: a::EffectBinding },
    Observe { observation: Observation, readback_manifest: Option<Vec<u8>> },
    Read { data: ReadData },
    RetirePartial { original_observation_id: String, receipt: remote::ObjectRef },
    ReconcilePublication { original_observation_id: String, receipt: remote::ObjectRef, readback_manifest: Vec<u8> },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SlotOwner { execution_id: String, attempt_id: String, specification_sha256: String }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct SlotData { slot_id: String, active: Option<SlotOwner> }
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct ReadUsage { execution_id: String, reads: u32, response_bytes: u64 }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeRequest {
    scope_id: String, scope_sha256: String,
    #[serde(default, deserialize_with="crate::admin_registry_policy::present")]
    policy_selection: Option<crate::admin_registry_policy::Selection>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveRequest { attempt_id: String, observation_id: String }
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReadRequest { attempt_id: String, read_id: String, original_observation_id: String }

fn object(o: &remote::ObjectRef) -> Result<(), LabError> {
    validate_digest(&o.sha256)?;
    if o.size_bytes == 0 || o.size_bytes > ex::MAX_OBJECT_BYTES { return Err(invalid("administrative original bound")); }
    Ok(())
}
fn image_digest(v: &str) -> Result<(), LabError> {
    validate_digest(v.strip_prefix("sha256:").ok_or_else(|| invalid("single image digest required"))?)
}
pub fn validate_target(t: &Target) -> Result<(), LabError> {
    if t.account_id != ACCOUNT || t.region != REGION || t.repository != REPOSITORY || t.platform != "linux/amd64"
        || t.local_image_id != t.manifest_digest || t.manifest_digest == t.config_digest
        || t.destination_tag.is_empty() || t.destination_tag.len() > 128
        || !t.destination_tag.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || matches!(t.destination_tag.as_bytes()[0], b'.' | b'-') {
        return Err(invalid("closed administrative cached-image target"));
    }
    image_digest(&t.local_image_id)?; image_digest(&t.manifest_digest)?; image_digest(&t.config_digest)
}
fn validate_oci_target(t: &Target) -> Result<(), LabError> {
    image_digest(&t.local_image_id)?;
    image_digest(&t.manifest_digest)?;
    image_digest(&t.config_digest)?;
    if t.account_id != ACCOUNT || t.region != REGION || t.repository != REPOSITORY
        || t.platform != "linux/amd64" || t.local_image_id == t.manifest_digest
        || t.local_image_id == t.config_digest || t.manifest_digest == t.config_digest
        || t.destination_tag != format!("sha256-{}", &t.manifest_digest[7..]) {
        return Err(invalid("OCI archive index, platform manifest, configuration or destination differs"));
    }
    Ok(())
}
fn publication_profile(version: u32, profile: &str) -> bool {
    matches!((version, profile), (1, PROFILE) | (2, OCI_PROFILE))
}
pub fn validate_declaration(d: &Declaration) -> Result<(), LabError> {
    if !publication_profile(d.schema_version, &d.profile) || d.token_expiry_unix_seconds == 0 { return Err(invalid("administrative declaration profile")); }
    validate_id(&d.owner_id)?; object(&d.implementation_directive)?;
    match d.schema_version {
        1 => validate_target(&d.target)?,
        2 => validate_oci_target(&d.target)?,
        _ => return Err(invalid("administrative declaration version")),
    }
    for h in [&d.image_qualification_sha256, &d.sender_source_sha256, &d.permission_sha256,
        &d.token_enrollment_sha256, &d.token_principal_sha256] { validate_digest(h)?; }
    Ok(())
}
pub fn validate_binding(b: &Binding) -> Result<(), LabError> {
    validate_declaration(&b.declaration)?;
    for h in [&b.enrollment_id, &b.sender_config_sha256, &b.cost_policy_sha256] { validate_digest(h)?; }
    Ok(())
}
pub fn validate_instrument(i: &Instrument) -> Result<(), LabError> {
    validate_binding(&i.purpose)?;
    if i.schema_version != i.purpose.declaration.schema_version || i.profile != i.purpose.declaration.profile || !(1..=3600).contains(&i.timeout_seconds)
        || !(1..=ex::MAX_OBJECT_BYTES).contains(&i.maximum_request_bytes)
        || !(1..=ex::MAX_OBJECT_BYTES).contains(&i.maximum_response_bytes) { return Err(invalid("administrative instrument bounds")); }
    Ok(())
}
pub fn decode_instrument(raw: &[u8]) -> Result<Option<Instrument>, LabError> {
    let v = match decode_record_json(raw) { Ok(v) => v, Err(_) => return Ok(None) };
    if !matches!(v.get("profile").and_then(Value::as_str), Some(PROFILE | OCI_PROFILE)) { return Ok(None); }
    let i: Instrument = payload(&v)?; validate_instrument(&i)?; Ok(Some(i))
}
pub fn validate_request(i: &Instrument, raw: &[u8]) -> Result<(), LabError> {
    validate_instrument(i)?;
    if raw.is_empty() || raw.len() as u64 > i.maximum_request_bytes { return Err(invalid("administrative request bound")); }
    let v = decode_record_json(raw)?; let q: Request = payload(&v)?;
    if q.schema_version != i.schema_version || q.declaration != i.purpose.declaration || canonical_record_bytes(&v)? != raw {
        return Err(conflict("administrative request/declaration differs"));
    }
    Ok(())
}
/// Stable effect identity excludes owner/directive/credential/source/cost epochs.
pub fn specification(b: &Binding) -> Result<Value, LabError> {
    validate_binding(b)?;
    Ok(match b.declaration.schema_version {
        1 => json!({"schema_version":1,"profile":"admin_registry_stable_target_v1","target":b.declaration.target}),
        2 => json!({"schema_version":2,"profile":"admin_registry_oci_target_v2","target":b.declaration.target}),
        _ => return Err(invalid("administrative specification version")),
    })
}
pub fn specification_sha256(b: &Binding) -> Result<String, LabError> {
    paid::digest(&specification(b)?)
}
pub fn semantic_sha256(spec: &str) -> Result<String, LabError> {
    validate_digest(spec)?; paid::digest(&json!({"profile":"admin_registry_semantic_v1","specification_sha256":spec}))
}
fn slot_id() -> Result<String, LabError> {
    paid::digest(&json!({"profile":"admin_registry_repository_slot_v1","account":ACCOUNT,"region":REGION,"repository":REPOSITORY}))
}
pub fn slot_key() -> Result<String, LabError> { Ok(key("admin_registry_active", &slot_id()?)) }
pub fn is_command(v: &str) -> bool { matches!(v, "admin_registry.scope_admit" | "admin_registry.observe" | "admin_registry.read_admit" | "admin_registry.retire_partial" | "admin_registry.reconcile_publication") }
pub(crate) fn paid_family(c:&Envelope,r:&impl StateReader,evidence:Option<&paid::Evidence>)->Result<Option<AdministrativeFamily>,LabError>{
    match c.command_type.as_str(){
        "reserved_paid.enroll"=>Ok(match evidence{Some(paid::Evidence::Enroll{data})
            if matches!(data.document.selection,paid::Selection::AdminRegistry{..})=>Some(AdministrativeFamily::Enroll),_=>None}),
        "reserved_paid.revoke"=>{let Some(id)=c.payload.get("enrollment_sha256").and_then(Value::as_str)else{return Ok(None)};
            let(_,d)=paid::data(r,id)?;Ok(matches!(d.document.selection,paid::Selection::AdminRegistry{..}).then_some(AdministrativeFamily::Revoke))},
        _=>Ok(None),
    }
}
/// Select existing ownership from canonical point reads. Caller-supplied
/// administrative flags, command names from another family, or a pure core
/// context by itself cannot select a scientific/Modal/Provider operation.
pub fn classify(c:&Envelope,r:&impl StateReader,evidence:Option<&ex::Evidence>)->Result<Option<AdministrativeFamily>,LabError>{
    let family=match c.command_type.as_str(){
        "admin_registry.scope_admit"=>{validate(c)?;Some(AdministrativeFamily::ScopeAdmit)},
        "admin_registry.observe"=>{validate(c)?;Some(AdministrativeFamily::Observe)},
        "admin_registry.read_admit"=>{validate(c)?;Some(AdministrativeFamily::ReadAdmit)},
        "admin_registry.retire_partial"=>{validate(c)?;Some(AdministrativeFamily::RetirePartial)},
        "admin_registry.reconcile_publication"=>{validate(c)?;Some(AdministrativeFamily::Observe)},
        "execution.submit"=>match c.payload.get("scope_id").and_then(Value::as_str){
            Some(id) if scope(r,id)?.is_some()=>Some(AdministrativeFamily::Submit),_=>None},
        "attempt.claim"|"attempt.consume_start"=>{
            let Some(id)=c.payload.get("attempt_id").and_then(Value::as_str)else{return Ok(None)};
            let(_,a)=ex::attempt(r,id)?;let(_,e)=ex::execution(r,&a.execution_id)?;
            if e.admin_registry.is_some(){Some(if c.command_type=="attempt.claim"{AdministrativeFamily::Claim}else{AdministrativeFamily::ConsumeStart})}else{None}
        }
        "reserved_paid.enroll"|"reserved_paid.revoke"=>return paid_family(c,r,match evidence{Some(ex::Evidence::ReservedPaid{evidence})=>Some(evidence),_=>None}),
        _=>None,
    };Ok(family)
}
pub(crate) fn require_context(r:&impl StateReader,cap:&AdministrativeCoreContext)->Result<(),LabError>{
    let(_,h)=handoff::current(r)?.ok_or_else(||conflict("administrative handoff absent"))?;
    if cap.generation!=h.document.target_generation{return Err(conflict("administrative context generation changed"));}Ok(())
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    match c.command_type.as_str() {
        "admin_registry.retire_partial" => correction::validate(c),
        "admin_registry.reconcile_publication" => reconciliation::validate(c),
        "admin_registry.scope_admit" => { let q: ScopeRequest = payload(&c.payload)?; validate_id(&q.scope_id)?; validate_digest(&q.scope_sha256) }
        "admin_registry.observe" => { let q: ObserveRequest = payload(&c.payload)?; validate_id(&q.attempt_id)?; validate_id(&q.observation_id) }
        "admin_registry.read_admit" => { let q: ReadRequest = payload(&c.payload)?; validate_id(&q.attempt_id)?; validate_id(&q.read_id)?; validate_id(&q.original_observation_id) }
        _ => Err(invalid("closed administrative registry command")),
    }
}
pub fn scope(r: &impl StateReader, id: &str) -> Result<Option<(Entity, ScopeData)>, LabError> {
    validate_id(id)?; let Some(e) = read(r, &key("admin_registry_scope", id))? else { return Ok(None) };
    let s: ScopeData = parse_stored(&e.data)?;
    if e.version != 1 || s.scope_id != id || paid::digest(&s.document)? != s.scope_sha256 { return Err(corrupt("administrative scope identity")); }
    validate_scope(&s.document)?; Ok(Some((e, s)))
}
fn validate_scope(s: &AdministrativeScopeDocument) -> Result<(), LabError> {
    if !publication_profile(s.schema_version, &s.profile) || s.entry.resource_class != ex::ResourceClass::Cpu
        || s.entry.maximum_reservation_nano_usd == Money::ZERO || !s.entry.grant_ids.is_empty()
        || s.entry.source_model_id.is_some() || s.entry.remote_tiny_transport.is_some() { return Err(invalid("administrative scope excludes scientific transport")); }
    validate_id(&s.owner_id)?; validate_id(&s.budget_id)?; object(&s.implementation_directive)?;
    for h in [&s.enrollment_id, &s.entry.specification_sha256, &s.entry.instrument_sha256, &s.entry.request_sha256] { validate_digest(h)?; }
    Ok(())
}
pub fn validate_execution(e: &ex::ExecutionData) -> Result<(), LabError> {
    let b = e.admin_registry.as_ref().ok_or_else(|| corrupt("administrative execution purpose absent"))?;
    validate_binding(b)?;
    if e.investigation_id.is_some() || e.provisioning.is_some() || e.source_model.is_some() || !e.grant_bindings.is_empty()
        || e.resource_class != ex::ResourceClass::Cpu || e.replication_of.is_some()
        || e.plan_sha256 != b.declaration.implementation_directive.sha256 || e.specification_sha256 != specification_sha256(b)? {
        return Err(corrupt("administrative execution mixed scientific ownership"));
    }
    Ok(())
}
pub(crate) fn match_enrollment(d: &paid::EnrollmentData, effect: &a::EffectBinding, i: &Instrument, request_bytes: u64) -> Result<(), LabError> {
    validate_instrument(i)?; let b = &i.purpose; let doc = &d.document;
    if doc.selection != (paid::Selection::AdminRegistry { declaration_sha256: paid::digest(&b.declaration)? })
        || doc.workspace_id.is_some() || doc.account_reference != ACCOUNT || b.enrollment_id != d.enrollment_id
        || b.sender_config_sha256 != doc.sender_config_sha256 || b.cost_policy_sha256 != doc.cost_policy_sha256
        || doc.valid_until_unix_seconds > b.declaration.token_expiry_unix_seconds
        || effect.resource_class != ex::ResourceClass::Cpu || effect.reservation_nano_usd != doc.maximum_reservation_nano_usd
        || effect.specification_sha256 != specification_sha256(b)? || i.timeout_seconds > doc.maximum_timeout_seconds
        || request_bytes == 0 || request_bytes > i.maximum_request_bytes || i.maximum_request_bytes > doc.maximum_request_bytes
        || Some(i.maximum_response_bytes) > doc.maximum_response_bytes { return Err(conflict("exact administrative paid enrollment differs")); }
    Ok(())
}
pub fn activation(r: &impl StateReader, effect: &a::EffectBinding, i: &Instrument, n: u64) -> Result<a::ActiveBinding, LabError> {
    let (_, d) = paid::data(r, &i.purpose.enrollment_id)?; match_enrollment(&d, effect, i, n)?;
    let (p, active) = a::require_active(r)?.ok_or_else(|| conflict("administrative activation absent"))?;
    if d.document.activation_id != active.activation_id || d.document.activation_current_version != p.version { return Err(conflict("administrative activation changed")); }
    Ok(a::ActiveBinding { handoff_id: d.document.handoff_id, activation_id: active.activation_id, current_version: p.version,
        capability_id: format!("admin-registry-{}", &d.enrollment_id[..32]), target_enrollment_sha256: d.enrollment_id,
        source_fence_fingerprint_sha256: active.fence.source_fence_fingerprint_sha256 })
}
fn check_context(cap: &AdministrativeCoreContext, generation: &str, producer: &str) -> Result<(), LabError> {
    if cap.generation != generation || producer != if cap.fixture { FIXTURE_SOURCE } else { SOURCE } {
        return Err(conflict("administrative generation/producer context differs"));
    }
    Ok(())
}
pub(crate) fn check_enrollment_context(cap:&AdministrativeCoreContext,d:&paid::EnrollmentData)->Result<(),LabError>{
    if !matches!(d.document.selection,paid::Selection::AdminRegistry{..}) {return Err(invalid("not administrative enrollment"));}
    check_context(cap,&d.document.generation,&d.producer_profile)
}
fn owner(r: &impl StateReader, id: &str) -> Result<(Entity, OwnerData), LabError> {
    let e = required(r, &key("admin_registry_owner", id))?; let d: OwnerData = parse_stored(&e.data)?;
    validate_id(&d.owner_id)?; validate_id(&d.generation)?; object(&d.implementation_directive)?; object(&d.origin)?;
    if e.version != 1 || d.owner_id != id || !matches!(d.producer_profile.as_str(), SOURCE | FIXTURE_SOURCE) { return Err(corrupt("administrative owner identity")); }
    Ok((e, d))
}
fn open(r: &impl StateReader) -> Result<(), LabError> {
    handoff::check_global_new_effect(r)?;
    if let Some(e) = read(r, "lab:control")? { let p: LabPause = parse_stored(&e.data)?; if p.paused { return Err(conflict("lab is paused")); } }
    Ok(())
}
/// Generic core routing cannot silently select administrative execution. This
/// pure context is not the Store's independently owned runtime capability.
pub(crate) fn require_administrative_context(c: &Envelope, r: &impl StateReader, cap: Option<&AdministrativeCoreContext>) -> Result<(), LabError> {
    let selected = if is_command(&c.command_type) { true }
        else if c.command_type == "execution.submit" { c.payload.get("scope_id").and_then(Value::as_str).map(|id| scope(r,id)).transpose()?.flatten().is_some() }
        else if let Some(id) = c.payload.get("attempt_id").and_then(Value::as_str) {
            match read(r, &key("attempt", id))? { Some(a) => { let a: ex::AttemptData = parse_stored(&a.data)?; ex::execution(r,&a.execution_id)?.1.admin_registry.is_some() }, None => false }
        } else if let Some(id)=c.payload.get("execution_id").and_then(Value::as_str){
            match read(r,&key("execution",id))?{Some(_)=>ex::execution(r,id)?.1.admin_registry.is_some(),None=>false}
        } else { false };
    if !selected { return Ok(()) }
    let cap = cap.ok_or_else(|| invalid("explicit administrative core context required"))?;
    let (_, h) = handoff::current(r)?.ok_or_else(|| conflict("administrative handoff absent"))?;
    if cap.generation != h.document.target_generation { return Err(conflict("administrative context generation changed")); }
    if !is_command(&c.command_type) && !matches!(c.command_type.as_str(),"execution.submit"|"attempt.claim"|"attempt.consume_start") { return Err(conflict("administrative purpose excludes generic recovery/collection")); }
    if let Some(id)=c.payload.get("scope_id").and_then(Value::as_str){if let Some((_,s))=scope(r,id)?{let(_,o)=owner(r,&s.document.owner_id)?;check_context(cap,&o.generation,&o.producer_profile)?;}}
    // A submit carries the ID of the attempt it will CREATE. Only these
    // existing-attempt families may resolve attempt ownership here.
    if matches!(c.command_type.as_str(),"attempt.claim"|"attempt.consume_start"|"admin_registry.observe"|"admin_registry.read_admit"|"admin_registry.retire_partial"|"admin_registry.reconcile_publication") {
        if let Some(id)=c.payload.get("attempt_id").and_then(Value::as_str){let(_,a)=ex::attempt(r,id)?;let(_,e)=ex::execution(r,&a.execution_id)?;
            if let Some(b)=e.admin_registry {let(_,o)=owner(r,&b.declaration.owner_id)?;check_context(cap,&o.generation,&o.producer_profile)?;}}
    }
    Ok(())
}
pub(crate) fn execution_gate(r: &impl StateReader, e: &ex::ExecutionData) -> Result<(Entity, ex::BudgetData), LabError> {
    validate_execution(e)?; open(r)?;
    let b = e.admin_registry.as_ref().unwrap(); let (oe,o) = owner(r,&b.declaration.owner_id)?;
    let (_, s) = scope(r,&e.scope_id)?.ok_or_else(|| corrupt("administrative scope missing"))?;
    let (_, d) = paid::data(r,&b.enrollment_id)?;
    if s.document.schema_version != b.declaration.schema_version || s.document.profile != b.declaration.profile
        || s.scope_sha256 != e.scope_sha256 || s.document.budget_id != e.budget_id || s.document.enrollment_id != b.enrollment_id
        || s.document.owner_id != o.owner_id || s.document.implementation_directive != o.implementation_directive
        || o.implementation_directive != b.declaration.implementation_directive || o.generation != d.document.generation
        || s.document.entry.specification_sha256 != e.specification_sha256 || s.document.entry.instrument_sha256 != e.instrument_sha256
        || s.document.entry.request_sha256 != e.request_sha256 || s.document.entry.maximum_reservation_nano_usd != e.reservation_nano_usd
        || oe.version != 1 { return Err(corrupt("administrative execution scope/owner differs")); }
    ex::budget(r,&e.budget_id)
}

fn cas(c:&Envelope,r:&impl StateReader)->Result<(),LabError>{
    for(k,v)in &c.preconditions{if read(r,k)?.map_or(0,|e|e.version)!=*v{return Err(conflict("administrative entity version changed"));}}
    Ok(())
}
fn slot(r:&impl StateReader)->Result<(Option<Entity>,SlotData),LabError>{
    let id=slot_id()?;let e=read(r,&key("admin_registry_active",&id))?;
    let d=match &e{Some(e)=>parse_stored(&e.data)?,None=>SlotData{slot_id:id.clone(),active:None}};
    if d.slot_id!=id{return Err(corrupt("administrative repository slot differs"));}
    if let Some(a)=&d.active {validate_id(&a.execution_id)?;validate_id(&a.attempt_id)?;validate_digest(&a.specification_sha256)?;}
    Ok((e,d))
}
pub(crate) fn claim_slot(c:&Envelope,r:&impl StateReader,e:&ex::ExecutionData,attempt_id:&str)->Result<Vec<Entity>,LabError>{
    validate_execution(e)?;let (old,mut d)=slot(r)?;require_precondition(c,&slot_key()?)?;
    if d.active.is_some(){return Err(conflict("repository has an unresolved active publication"));}
    // This bounded capacity set has at most the original two CPU slots; no
    // unrelated execution history or settled publication is scanned.
    if let Some(v)=read(r,&key("resource_capacity","cpu"))?{let cap:ex::CapacityData=parse_stored(&v.data)?;
        paid::check_provisioning_capacity(r,&cap.active_attempt_ids)?;}
    d.active=Some(SlotOwner{execution_id:e.execution_id.clone(),attempt_id:attempt_id.into(),specification_sha256:e.specification_sha256.clone()});
    Ok(vec![match old{Some(old)=>changed(old,to_value(d)?)?,None=>created("admin_registry_active",&slot_id()?,to_value(d)?)}])
}
pub(crate) fn check_slot(c:&Envelope,r:&impl StateReader,e:&ex::ExecutionData)->Result<(),LabError>{
    let (_,s)=slot(r)?;require_precondition(c,&slot_key()?)?;
    if s.active!=Some(SlotOwner{execution_id:e.execution_id.clone(),attempt_id:e.current_attempt_id.clone(),specification_sha256:e.specification_sha256.clone()}){
        return Err(conflict("consumed administrative slot ownership changed"));
    }Ok(())
}
pub(crate) fn check_execution_command(c:&Envelope,r:&impl StateReader,e:&ex::ExecutionData)->Result<(),LabError>{
    let b=e.admin_registry.as_ref().ok_or_else(||invalid("administrative purpose absent"))?;
    require_precondition(c,&key("admin_registry_scope",&e.scope_id))?;
    require_precondition(c,&key("admin_registry_owner",&b.declaration.owner_id))?;
    if c.command_type=="attempt.consume_start" {check_slot(c,r,e)?;}
    else if c.command_type=="attempt.claim" {require_precondition(c,&slot_key()?)?;}
    Ok(())
}

pub(crate) fn submit(c:&Envelope,r:&impl StateReader,evidence:&ex::Evidence)->Result<Transition,LabError>{
    cas(c,r)?;open(r)?;
    let ex::Command::Submit(q)=ex::request(c)? else{return Err(invalid("administrative submission command"));};
    let(se,s)=scope(r,&q.scope_id)?.ok_or_else(||invalid("administrative scope absent"))?;
    let entry=&s.document.entry;
    if q.resource_class!=ex::ResourceClass::Cpu||q.replication_of.is_some()||q.specification_sha256!=entry.specification_sha256
        ||q.instrument_sha256!=entry.instrument_sha256||q.request_sha256!=entry.request_sha256||q.reservation_nano_usd!=entry.maximum_reservation_nano_usd{
        return Err(conflict("administrative submission differs from selected scope"));
    }
    ex::check_objects(evidence,&[&q.specification_sha256,&q.instrument_sha256,&q.request_sha256])?;
    let d=paid::selected(c,r)?.ok_or_else(||conflict("administrative paid selection absent"))?;
    let(_,o)=owner(r,&s.document.owner_id)?;
    if d.enrollment_id!=s.document.enrollment_id||d.document.budget_id!=s.document.budget_id
        ||o.implementation_directive!=s.document.implementation_directive||o.generation!=d.document.generation{return Err(conflict("administrative scope ownership changed"));}
    let admitted=a::selected(r,&s.scope_id,&q.specification_sha256)?.ok_or_else(||invalid("administrative operational scope absent"))?;
    paid::match_effect(&d,&admitted.effect,r)?;
    let a::Effect::AdminRegistry{instrument,..}=&admitted.effect.effect else{return Err(conflict("administrative scope mixed another effect"));};
    let binding=instrument.purpose.clone();
    let semantic=if let Some(a::PolicySelection::Publication(selection))=&admitted.policy_selection {
        let run=selection.run_id(&q.specification_sha256)?;
        if selection.corrected(){correction::preconditions(c)?;}
        crate::admin_registry_policy::Selection::check_actors(&run, &q.execution_id, &q.attempt_id, None)?;
        run
    } else {semantic_sha256(&q.specification_sha256)?};
    let sk=key("execution_spec",&semantic);require_precondition(c,&sk)?;
    if let Some(index)=read(r,&sk)?{
        let x:ex::SemanticData=parse_stored(&index.data)?;
        let(oe,old)=ex::execution(r,&x.execution_id)?;require_precondition(c,&oe.key)?;
        if x.semantic_sha256!=semantic||x.investigation_id.is_some()||x.specification_sha256!=q.specification_sha256
            ||old.admin_registry.as_ref()!=Some(&binding)||old.specification_sha256!=q.specification_sha256
            ||old.instrument_sha256!=q.instrument_sha256||old.request_sha256!=q.request_sha256{return Err(conflict("stable publication already has another consumed binding"));}
        return Ok(Transition{writes:vec![],outcome:json!({"execution_id":old.execution_id,"attempt_id":old.first_attempt_id,"reused":true,"dispatch_authorized":false})});
    }
    handoff::check_handoff_budget(r,&s.document.budget_id)?;handoff::check_new_effect(r,ex::ResourceClass::Cpu)?;
    let(be,mut budget)=ex::budget(r,&s.document.budget_id)?;
    for k in [&se.key,&be.key,&key("execution",&q.execution_id),&key("attempt",&q.attempt_id),&key("operational_execution",&q.execution_id)]{require_precondition(c,k)?;}
    for k in [key("execution",&q.execution_id),key("attempt",&q.attempt_id),key("operational_execution",&q.execution_id)]{absent(r,&k)?;}
    require_precondition(c,&key("authority_activation_current",&admitted.activation.handoff_id))?;
    accounting::indexed_budget_totals(&budget.authority,&budget.totals).map_err(|_|conflict("administrative budget invalid"))?
        .check_reservation(q.reservation_nano_usd).map_err(|_|conflict("administrative released funds unavailable"))?;
    let ledger=accounting::new_first_execution(q.execution_id.clone(),q.attempt_id.clone(),q.reservation_nano_usd).map_err(|_|invalid("administrative execution reservation"))?;
    let contribution=accounting::execution_contribution(&ledger).map_err(|_|invalid("administrative contribution"))?;
    budget.totals=accounting::replace_contribution(&budget.totals,None,Some(&contribution)).map_err(|_|invalid("administrative budget contribution"))?;
    let execution=ex::ExecutionData{execution_id:q.execution_id.clone(),investigation_id:None,scope_id:q.scope_id,
        scope_sha256:s.scope_sha256,plan_sha256:s.document.implementation_directive.sha256,budget_id:s.document.budget_id,
        specification_sha256:q.specification_sha256.clone(),instrument_sha256:q.instrument_sha256,request_sha256:q.request_sha256,
        resource_class:ex::ResourceClass::Cpu,reservation_nano_usd:q.reservation_nano_usd,first_attempt_id:q.attempt_id.clone(),
        current_attempt_id:q.attempt_id.clone(),first_collection_id:None,hard_conflict:false,replication_of:None,grant_bindings:vec![],
        ledger,source_model:None,provisioning:None,admin_registry:Some(binding)};
    validate_execution(&execution)?;
    let attempt=ex::AttemptData{attempt_id:q.attempt_id.clone(),execution_id:q.execution_id.clone(),status:ex::AttemptStatus::Queued,
        worker_id:None,consumption_command_id:None,collection_id:None,recovery_reason:None};
    Ok(Transition{writes:vec![changed(be,to_value(budget)?)?,created("execution",&q.execution_id,to_value(execution)?),
        created("attempt",&q.attempt_id,to_value(attempt)?),created("execution_spec",&semantic,to_value(ex::SemanticData{
            semantic_sha256:semantic.clone(),investigation_id:None,specification_sha256:q.specification_sha256,execution_id:q.execution_id.clone()})?),
        created("operational_execution",&q.execution_id,to_value(a::OperationalExecution{execution_id:q.execution_id.clone(),admitted})?)],
        outcome:json!({"execution_id":q.execution_id,"attempt_id":q.attempt_id,"reused":false,"status":"queued","reservation_nano_usd":q.reservation_nano_usd,"dispatch_authorized":false})})
}

pub fn decide(c:&Envelope,r:&impl StateReader,evidence:Option<&Evidence>,cap:&AdministrativeCoreContext)->Result<Transition,LabError>{
    validate(c)?;cas(c,r)?;
    match c.command_type.as_str(){
        "admin_registry.scope_admit"=>{
            open(r)?;let q:ScopeRequest=payload(&c.payload)?;
            let Some(Evidence::Scope{scope_sha256,document:s,owner:o,effect})=evidence else{return Err(invalid("captured administrative scope/directive required"));};
            validate_scope(s)?;object(&o.origin)?;check_context(cap,&o.generation,&o.producer_profile)?;
            let d=paid::selected(c,r)?.ok_or_else(||conflict("qualified administrative paid enrollment absent"))?;
            check_enrollment_context(cap,&d)?;paid::match_effect(&d,effect,r)?;
            if *scope_sha256!=q.scope_sha256||paid::digest(s)?!=*scope_sha256||s.enrollment_id!=d.enrollment_id
                ||s.budget_id!=d.document.budget_id||s.owner_id!=o.owner_id||s.implementation_directive!=o.implementation_directive
                ||o.generation!=d.document.generation||effect.specification_sha256!=s.entry.specification_sha256
                ||effect.instrument_sha256!=s.entry.instrument_sha256||effect.request_sha256!=s.entry.request_sha256
                ||effect.reservation_nano_usd!=s.entry.maximum_reservation_nano_usd{return Err(conflict("administrative scope/directive/effect differs"));}
            let a::Effect::AdminRegistry{instrument,..}=&effect.effect else{return Err(invalid("not administrative registry effect"));};
            if instrument.purpose.declaration.sender_source_sha256 == crate::admin_registry_policy::CORRECTED_SENDER
                && !q.policy_selection.as_ref().is_some_and(crate::admin_registry_policy::Selection::corrected) {
                return Err(conflict("corrected publication requires the selected superseding scope"));
            }
            if instrument.schema_version != s.schema_version || instrument.profile != s.profile
                || instrument.purpose.declaration.owner_id!=o.owner_id||instrument.purpose.declaration.implementation_directive!=o.implementation_directive{return Err(conflict("administrative declaration version or owner differs"));}
            let ok=key("admin_registry_owner",&o.owner_id);let sk=key("admin_registry_scope",&q.scope_id);let pk=key("reserved_paid_scope",&q.scope_id);
            for k in [&ok,&sk,&pk]{require_precondition(c,k)?;}absent(r,&sk)?;absent(r,&pk)?;
            // A scope identifier cannot simultaneously belong to research.
            require_precondition(c,&key("execution_scope",&q.scope_id))?;absent(r,&key("execution_scope",&q.scope_id))?;
            let mut writes=vec![];
            if let Some(old)=read(r,&ok)?{if old.version!=1||old.data!=to_value(o)?{return Err(conflict("immutable administrative owner changed"));}}
            else{writes.push(created("admin_registry_owner",&o.owner_id,to_value(o)?));}
            if let Some(selection) = &q.policy_selection {
                if selection.corrected(){correction::preconditions(c)?;}
                selection.check_scope(c, &q.scope_id, &d, o, effect)?;
            }
            let selected = q.policy_selection.map(a::PolicySelection::Publication);
            writes.extend(a::scope_admission_selected(r,c,&q.scope_id,std::slice::from_ref(&s.entry),Some(&BTreeMap::from([(effect.specification_sha256.clone(),effect.clone())])),selected.as_ref())?);
            writes.push(created("admin_registry_scope",&q.scope_id,to_value(ScopeData{scope_id:q.scope_id.clone(),scope_sha256:q.scope_sha256,document:s.clone()})?));
            writes.push(created("reserved_paid_scope",&q.scope_id,to_value(paid::ScopeBinding{scope_id:q.scope_id.clone(),enrollment_id:d.enrollment_id})?));
            writes.extend(paid::private_mark(r,&o.origin)?);
            Ok(Transition{writes,outcome:json!({"scope_id":q.scope_id,"owner_id":o.owner_id,"scientific_objective_created":false,"dispatch_authorized":false,"sender_enabled":false})})
        }
        "admin_registry.observe"=>observe(c,r,evidence,cap),
        "admin_registry.read_admit"=>read_admit(c,r,evidence,cap),
        "admin_registry.retire_partial"=>correction::retire(c,r,evidence,cap),
        "admin_registry.reconcile_publication"=>reconciliation::decide(c,r,evidence,cap),
        _=>Err(invalid("unsupported administrative registry command")),
    }
}

pub fn observation(r:&impl StateReader,id:&str)->Result<Observation,LabError>{
    validate_id(id)?;let e=required(r,&key("admin_registry_observation",id))?;let o:Observation=parse_stored(&e.data)?;
    if e.version!=1||o.observation_id!=id{return Err(corrupt("administrative observation identity"));}
    validate_observation(&o)?;Ok(o)
}
pub fn original_observation_key(attempt_id:&str)->Result<String,LabError>{
    validate_id(attempt_id)?;Ok(key("admin_registry_original_observation",attempt_id))
}
fn original_observation(r:&impl StateReader,attempt_id:&str)->Result<Observation,LabError>{
    let e=required(r,&original_observation_key(attempt_id)?)?;let o:Observation=parse_stored(&e.data)?;
    validate_observation(&o)?;
    if e.version!=1||o.attempt_id!=attempt_id||o.read_id.is_some(){return Err(corrupt("administrative original observation index differs"));}
    Ok(o)
}
fn validate_observation(o:&Observation)->Result<(),LabError>{
    for id in [&o.observation_id,&o.execution_id,&o.attempt_id,&o.worker_id,&o.consumption_command_id]{validate_id(id)?;}
    for h in [&o.request_sha256,&o.enrollment_id]{validate_digest(h)?;}object(&o.receipt)?;
    if let Some(id)=&o.read_id{validate_id(id)?;}Ok(())
}
/// Public manifest bytes are checked, not a caller's `published=true` assertion.
/// The Store must separately authenticate actual destination/account provenance.
pub fn verify_readback_manifest(raw:&[u8],target:&Target)->Result<(),LabError>{
    validate_target(target)?;
    verify_manifest_contents(raw, target)
}
pub fn verify_declared_manifest(raw: &[u8], declaration: &Declaration) -> Result<(), LabError> {
    validate_declaration(declaration)?;
    verify_manifest_contents(raw, &declaration.target)
}
fn verify_manifest_contents(raw:&[u8],target:&Target)->Result<(),LabError>{
    if raw.is_empty()||raw.len() as u64>ex::MAX_OBJECT_BYTES
        ||format!("sha256:{:x}",Sha256::digest(raw))!=target.manifest_digest{return Err(conflict("registry manifest bytes differ"));}
    let v=decode_record_json(raw)?;let m=v.as_object().ok_or_else(||invalid("registry manifest object"))?;
    if m.get("schemaVersion").and_then(Value::as_u64)!=Some(2)
        ||!matches!(m.get("mediaType").and_then(Value::as_str),Some("application/vnd.oci.image.manifest.v1+json"|"application/vnd.docker.distribution.manifest.v2+json")){
        return Err(conflict("registry single-manifest profile differs"));
    }
    let cfg=m.get("config").and_then(Value::as_object).ok_or_else(||invalid("registry manifest config"))?;
    if cfg.get("digest").and_then(Value::as_str)!=Some(target.config_digest.as_str())
        ||cfg.get("size").and_then(Value::as_u64).is_none_or(|n|n==0||n>ex::MAX_OBJECT_BYTES){return Err(conflict("registry readback config differs"));}
    let layers=m.get("layers").and_then(Value::as_array).ok_or_else(||invalid("registry manifest layers"))?;
    if layers.is_empty()||layers.len()>128{return Err(invalid("registry manifest layer bound"));}
    for layer in layers{
        let l=layer.as_object().ok_or_else(||invalid("registry layer descriptor"))?;
        image_digest(l.get("digest").and_then(Value::as_str).ok_or_else(||invalid("registry layer digest"))?)?;
        if l.get("size").and_then(Value::as_u64).is_none_or(|n|n==0||n>1u64<<40){return Err(invalid("registry layer size"));}
    }
    Ok(())
}
fn original(r:&impl StateReader,e:&ex::ExecutionData,cap:&AdministrativeCoreContext)->Result<paid::EnrollmentData,LabError>{
    validate_execution(e)?;let b=e.admin_registry.as_ref().unwrap();let(_,d)=paid::data(r,&b.enrollment_id)?;
    let(_,o)=owner(r,&b.declaration.owner_id)?;check_context(cap,&d.document.generation,&o.producer_profile)?;
    let bound=required(r,&key("operational_execution",&e.execution_id))?;let bound:a::OperationalExecution=parse_stored(&bound.data)?;
    let a::Effect::AdminRegistry{instrument,request_bytes}=&bound.admitted.effect.effect else{return Err(corrupt("original administrative effect differs"));};
    match_enrollment(&d,&bound.admitted.effect,instrument,*request_bytes)?;
    if bound.execution_id!=e.execution_id||instrument.purpose!=*b||o.generation!=d.document.generation
        ||o.implementation_directive!=b.declaration.implementation_directive{return Err(corrupt("original administrative owner/enrollment differs"));}
    Ok(d)
}
fn observe(c:&Envelope,r:&impl StateReader,evidence:Option<&Evidence>,cap:&AdministrativeCoreContext)->Result<Transition,LabError>{
    let q:ObserveRequest=payload(&c.payload)?;
    let Some(Evidence::Observe{observation:o,readback_manifest})=evidence else{return Err(invalid("owned administrative receipt required"));};
    apply_observation(c,r,&q,o,readback_manifest,cap,None)
}
fn apply_observation(c:&Envelope,r:&impl StateReader,q:&ObserveRequest,o:&Observation,
    readback_manifest:&Option<Vec<u8>>,cap:&AdministrativeCoreContext,linked_writes:Option<Vec<Entity>>)->Result<Transition,LabError>{
    validate_observation(o)?;
    let(ae,mut attempt)=ex::attempt(r,&q.attempt_id)?;let(ee,mut e)=ex::execution(r,&attempt.execution_id)?;
    let d=original(r,&e,cap)?;
    let response_bound=d.document.maximum_response_bytes.ok_or_else(||corrupt("administrative response bound absent"))?;
    let(be,mut budget)=ex::budget(r,&e.budget_id)?;let ce=required(r,&key("resource_capacity","cpu"))?;
    let mut capacity:ex::CapacityData=parse_stored(&ce.data)?;
    let we=required(r,&key("worker",&o.worker_id))?;let mut worker:ex::WorkerData=parse_stored(&we.data)?;
    let ok=key("admin_registry_observation",&q.observation_id);
    for k in [&ae.key,&ee.key,&be.key,&ce.key,&we.key,&ok]{require_precondition(c,k)?;}absent(r,&ok)?;check_slot(c,r,&e)?;
    if o.observation_id!=q.observation_id||o.attempt_id!=q.attempt_id||o.execution_id!=e.execution_id
        ||e.current_attempt_id!=attempt.attempt_id||attempt.status!=ex::AttemptStatus::StartConsumed
        ||attempt.worker_id.as_deref()!=Some(o.worker_id.as_str())||attempt.consumption_command_id.as_deref()!=Some(o.consumption_command_id.as_str())
        ||o.request_sha256!=e.request_sha256||o.enrollment_id!=d.enrollment_id||o.receipt.size_bytes>response_bound
        ||readback_manifest.as_ref().is_some_and(|raw|raw.len() as u64>response_bound)
        ||worker.worker_id!=o.worker_id||worker.active_attempt_id.as_deref()!=Some(o.attempt_id.as_str())
        ||capacity.resource_class!=ex::ResourceClass::Cpu||!capacity.active_attempt_ids.contains(&o.attempt_id){return Err(conflict("administrative receipt is not the exact consumed publication"));}
    match(o.outcome,readback_manifest){
        (Outcome::Published,Some(raw))=>verify_declared_manifest(raw,&e.admin_registry.as_ref().unwrap().declaration)?,
        (Outcome::Published,None)=>return Err(invalid("owned exact registry readback required")),
        (_,Some(_))=>return Err(invalid("readback bytes supplied for non-publication outcome")),
        (_,None)=>{},
    }
    let mut reads=vec![];
    if let Some(writes)=linked_writes{
        reads=writes;
    }else if let Some(id)=&o.read_id{
        let re=required(r,&key("admin_registry_read",id))?;require_precondition(c,&re.key)?;let mut x:ReadData=parse_stored(&re.data)?;
        if re.version!=1||x.execution_id!=o.execution_id||x.attempt_id!=o.attempt_id||x.worker_id!=o.worker_id
            ||x.consumption_command_id!=o.consumption_command_id||x.request_sha256!=o.request_sha256
            ||x.enrollment_id!=o.enrollment_id||x.observation_id.is_some()||o.receipt.size_bytes>x.maximum_response_bytes
            ||readback_manifest.as_ref().is_some_and(|raw|raw.len() as u64>x.maximum_response_bytes){return Err(conflict("administrative read correlation or selected response bound differs"));}
        x.observation_id=Some(o.observation_id.clone());reads.push(changed(re,to_value(x)?)?);

    }else{
        let original_key=original_observation_key(&o.attempt_id)?;require_precondition(c,&original_key)?;absent(r,&original_key)?;
        reads.push(created("admin_registry_original_observation",&o.attempt_id,to_value(o)?));
    }
    let old=accounting::execution_contribution(&e.ledger).map_err(|_|invalid("administrative original contribution"))?;
    let status=match o.outcome{Outcome::Pending|Outcome::Unknown=>accounting::Status::Uncertain,
        Outcome::Published=>accounting::Status::Completed,Outcome::Refused=>accounting::Status::Refused,Outcome::Failed=>accounting::Status::Failed};
    e.ledger=accounting::project_remote_collection(&e.ledger,&attempt.attempt_id,status,e.hard_conflict).map_err(|_|conflict("administrative collection transition refused"))?;
    let terminal=!matches!(o.outcome,Outcome::Pending|Outcome::Unknown);
    let mut writes=vec![];
    if terminal{
        attempt.status=match o.outcome{Outcome::Published=>ex::AttemptStatus::Completed,Outcome::Failed=>ex::AttemptStatus::Failed,Outcome::Refused=>ex::AttemptStatus::Refused,_=>unreachable!()};
        attempt.collection_id=Some(o.observation_id.clone());if e.first_collection_id.is_none(){e.first_collection_id=Some(o.observation_id.clone());}
        capacity.active_attempt_ids.retain(|id|id!=&o.attempt_id);worker.active_attempt_id=None;
        let(se,mut s)=slot(r)?;s.active=None;writes.push(changed(se.ok_or_else(||corrupt("administrative slot absent"))?,to_value(s)?)?);
    }
    let new=accounting::execution_contribution(&e.ledger).map_err(|_|invalid("administrative projected contribution"))?;
    budget.totals=accounting::replace_contribution(&budget.totals,Some(&old),Some(&new)).map_err(|_|invalid("administrative contribution replacement"))?;
    writes.extend([changed(ae,to_value(attempt)?)?,changed(ee,to_value(e)?)?,changed(be,to_value(budget)?)?,changed(ce,to_value(capacity)?)?,
        changed(we,to_value(worker)?)?,created("admin_registry_observation",&o.observation_id,to_value(o)?) ]);
    writes.extend(reads);writes.extend(paid::private_mark(r,&o.receipt)?);
    Ok(Transition{writes,outcome:json!({"observation_id":o.observation_id,"publication_readback_verified":o.outcome==Outcome::Published,
        "cost_known":false,"holds_released":false,"settled":false,"dispatch_authorized":false,"scientific_authority":false,"retry_authorized":false})})
}
fn read_admit(c:&Envelope,r:&impl StateReader,evidence:Option<&Evidence>,cap:&AdministrativeCoreContext)->Result<Transition,LabError>{
    let q:ReadRequest=payload(&c.payload)?;let Some(Evidence::Read{data:x})=evidence else{return Err(invalid("owned administrative read preparation required"));};
    admit_read(c,r,&q,x,cap,None)
}
fn admit_read(c:&Envelope,r:&impl StateReader,q:&ReadRequest,x:&ReadData,cap:&AdministrativeCoreContext,terminal:Option<&str>)->Result<Transition,LabError>{
    let(ae,a)=ex::attempt(r,&q.attempt_id)?;let(ee,e)=ex::execution(r,&a.execution_id)?;let d=original(r,&e,cap)?;
    let allowance=d.document.image_read_allowance.as_ref().ok_or_else(||conflict("administrative policy grants no read tail"))?;
    let prior=observation(r,&q.original_observation_id)?;let first=original_observation(r,&a.attempt_id)?;
    let(be,budget)=ex::budget(r,&e.budget_id)?;
    let uk=key("admin_registry_read_usage",&e.execution_id);let rk=key("admin_registry_read",&q.read_id);
    for k in [&ae.key,&ee.key,&be.key,&uk,&rk,&original_observation_key(&a.attempt_id)?]{require_precondition(c,k)?;}absent(r,&rk)?;check_slot(c,r,&e)?;
    if a.status!=ex::AttemptStatus::StartConsumed||e.current_attempt_id!=a.attempt_id||e.reservation_nano_usd==Money::ZERO
        ||e.ledger.attempts().last().is_none_or(|a|a.known_cost().is_some())
        ||budget.totals.reserved_nano_usd.get()<i128::from(e.reservation_nano_usd.get())
        ||x.read_id!=q.read_id||x.attempt_id!=a.attempt_id||x.execution_id!=e.execution_id
        ||x.worker_id!=a.worker_id.clone().unwrap_or_default()||Some(x.consumption_command_id.as_str())!=a.consumption_command_id.as_deref()
        ||x.request_sha256!=e.request_sha256||x.enrollment_id!=d.enrollment_id||x.original_observation_id!=q.original_observation_id
        ||prior!=first||x.original_receipt!=prior.receipt||prior.execution_id!=e.execution_id||prior.attempt_id!=a.attempt_id
        ||prior.request_sha256!=e.request_sha256||prior.enrollment_id!=d.enrollment_id||prior.consumption_command_id!=x.consumption_command_id
        ||!matches!(prior.outcome,Outcome::Pending|Outcome::Unknown)||prior.read_id.is_some()||x.observation_id.is_some()
        ||x.maximum_response_bytes!=allowance.maximum_response_bytes||x.timeout_seconds!=allowance.maximum_timeout_seconds{
        return Err(conflict("administrative read is not the original consumed unknown publication"));
    }
    let old=read(r,&uk)?;let mut usage=match &old{Some(v)=>{let u:ReadUsage=parse_stored(&v.data)?;if u.execution_id!=e.execution_id{return Err(corrupt("administrative read owner differs"));}u},None=>ReadUsage{execution_id:e.execution_id.clone(),reads:0,response_bytes:0}};
    usage.reads=usage.reads.checked_add(1).ok_or_else(||conflict("administrative read count overflow"))?;
    usage.response_bytes=usage.response_bytes.checked_add(x.maximum_response_bytes).ok_or_else(||conflict("administrative read bytes overflow"))?;
    if usage.reads>allowance.maximum_reads||usage.response_bytes>allowance.aggregate_response_bytes{return Err(conflict("administrative read allocation exhausted"));}
    let mut retained=x.clone();retained.observation_id=terminal.map(str::to_owned);
    Ok(Transition{writes:vec![match old{Some(v)=>changed(v,to_value(usage)?)?,None=>created("admin_registry_read_usage",&e.execution_id,to_value(usage)?)},
        created("admin_registry_read",&q.read_id,to_value(retained)?)],outcome:json!({"read_id":q.read_id,"allocation_debited":true,
            "push_permit_minted":false,"holds_released":false,"settled":false,"retry_authorized":false})})
}

#[cfg(test)]
#[path = "admin_registry_tests.rs"]
mod tests;
