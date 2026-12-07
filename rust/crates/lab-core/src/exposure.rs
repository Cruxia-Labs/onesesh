//! Closed retained-exposure accounting. Evidence authentication belongs to the
//! Store; this reducer never establishes financial or dispatch qualification.
use super::*;
use lab_accounting::legacy_exposure as calc;
pub const PRODUCTION_PROFILE: &str = "retained_unqualified_exposure_v1";
pub const FIXTURE_PROFILE: &str = "test_fixture_exposure_v1";
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub mapping_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct GroupSelection {
    pub group_id: String,
    pub execution_ids: Vec<String>,
    pub members: Vec<calc::AttemptRef>,
    pub fact_sha256: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MappingDocument {
    pub schema_version: u32,
    pub profile: String,
    pub handoff_id: String,
    pub source_inventory_sha256: String,
    pub groups: Vec<GroupSelection>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Bindings {
    pub handoff_pointer: Entity,
    pub opening: Entity,
    pub obligations: Vec<Entity>,
    pub budget: Entity,
    pub current: Option<Entity>,
    pub previous: Option<Entity>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct CurrentData {
    pub handoff_id: String,
    pub mapping_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ExposureData {
    pub mapping_sha256: String,
    pub document: MappingDocument,
    pub producer_profile: String,
    pub source: calc::SourceInventory,
    pub groups: Vec<calc::ExposureGroup>,
    pub margin_state: calc::MarginState,
    pub private_objects: Vec<handoff::PrivateArchiveIdentity>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub bindings: Bindings,
    pub document: MappingDocument,
    pub producer_profile: String,
    pub groups: Vec<calc::ExposureGroup>,
    pub private_objects: Vec<handoff::PrivateArchiveIdentity>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Window {
    pub mapping_sha256: String,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}
/// A local effect lease is not a financial BoundFact or provider liability cap.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AdmissionWindow {
    Financial(Window),
    Calibration {from:u64,until:u64},
    OlmoSetup {from:u64,until:u64},
    OlmoGpu {from:u64,until:u64},
    ReservedPaidOperation {
        enrollment_id: String,
        valid_from_unix_seconds: u64,
        valid_until_unix_seconds: u64,
    },
    ExistingHostLocal {
        policy_sha256: String,
        valid_from_unix_seconds: u64,
        valid_until_unix_seconds: u64,
    },
    ReservedPaidSandbox {
        enrollment_id: String,
        valid_from_unix_seconds: u64,
        valid_until_unix_seconds: u64,
    },
}
impl AdmissionWindow {
    pub fn valid_until_unix_seconds(&self) -> u64 {
        match self {
            Self::Financial(w) => w.valid_until_unix_seconds,
            Self::Calibration {until,..} => *until,
            Self::OlmoSetup {until,..} | Self::OlmoGpu {until,..} => *until,
            Self::ReservedPaidOperation { valid_until_unix_seconds, .. } => *valid_until_unix_seconds,
            Self::ExistingHostLocal {
                valid_until_unix_seconds,
                ..
            } => *valid_until_unix_seconds,
            Self::ReservedPaidSandbox {
                valid_until_unix_seconds,
                ..
            } => *valid_until_unix_seconds,
        }
    }
}
fn account<T>(r: Result<T, lab_accounting::AccountingError>) -> Result<T, LabError> {
    r.map_err(|_| conflict("inherited exposure accounting or qualification is invalid"))
}
pub fn digest<T: Serialize>(value: &T) -> Result<String, LabError> {
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_record_bytes(&to_value(value)?)?)
    ))
}
pub fn is_command(t: &str) -> bool {
    t == "authority.exposure_record"
}
pub fn request(c: &Envelope) -> Result<Request, LabError> {
    if !is_command(&c.command_type) {
        return Err(invalid("not an exposure command"));
    }
    payload(&c.payload)
}
pub fn validate(c: &Envelope) -> Result<(), LabError> {
    validate_digest(&request(c)?.mapping_sha256)
}
fn supplied(c: &Envelope, r: &impl StateReader) -> Result<(), LabError> {
    for (k, v) in &c.preconditions {
        if read(r, k)?.as_ref().map_or(0, |e| e.version) != *v {
            return Err(conflict("exposure entity version changed"));
        }
    }
    Ok(())
}
fn cas(c: &Envelope, e: &Entity) -> Result<(), LabError> {
    require_precondition(c, &e.key)
}
pub fn capture(c: &Envelope, r: &impl StateReader) -> Result<Bindings, LabError> {
    validate_envelope(c)?;
    let q = request(c)?;
    supplied(c, r)?;
    let (opening, h) =
        handoff::current(r)?.ok_or_else(|| conflict("exposure requires an inherited opening"))?;
    let pointer = required(r, handoff::CURRENT_KEY)?;
    cas(c, &pointer)?;
    cas(c, &opening)?;
    let mut obligations = Vec::new();
    for id in &h.imported_execution_ids {
        let e = required(r, &key("imported_obligation", id))?;
        cas(c, &e)?;
        obligations.push(e);
    }
    obligations.sort_by(|a, b| a.key.cmp(&b.key));
    let (budget, _) = execution::budget(r, &h.document.budget_id)?;
    cas(c, &budget)?;
    let ck = key("inherited_exposure_current", &h.handoff_id);
    require_precondition(c, &ck)?;
    let current = read(r, &ck)?;
    let previous = if let Some(e) = &current {
        let d: CurrentData = parse_stored(&e.data)?;
        if d.handoff_id != h.handoff_id {
            return Err(corrupt("exposure pointer owner differs"));
        }
        let p = required(r, &key("inherited_exposure", &d.mapping_sha256))?;
        cas(c, &p)?;
        Some(p)
    } else {
        None
    };
    let nk = key("inherited_exposure", &q.mapping_sha256);
    require_precondition(c, &nk)?;
    absent(r, &nk)?;
    Ok(Bindings {
        handoff_pointer: pointer,
        opening,
        obligations,
        budget,
        current,
        previous,
    })
}
/// Every original execution and attempt, including settled ones. D/H belong to
/// whole executions and are each counted once. This identity is not source auth.
pub fn source_inventory(b: &Bindings) -> Result<calc::SourceInventory, LabError> {
    let h: handoff::HandoffData = parse_stored(&b.opening.data)?;
    let expected: BTreeSet<_> = h.imported_execution_ids.iter().cloned().collect();
    let mut seen = BTreeSet::new();
    let mut executions = Vec::new();
    for e in &b.obligations {
        let d: handoff::ImportedObligationData = parse_stored(&e.data)?;
        if e.version != 1
            || e.key != key("imported_obligation", &d.imported_id)
            || d.handoff_id != h.handoff_id
            || !seen.insert(d.imported_id.clone())
        {
            return Err(corrupt("original exposure row identity differs"));
        }
        let mut attempts = Vec::new();
        for a in &d.source.attempts {
            attempts.push(calc::AttemptFact {
                attempt_id: a.source_attempt_id.clone(),
                facts_sha256: digest(a)?,
            });
        }
        attempts.sort_by(|a, b| a.attempt_id.cmp(&b.attempt_id));
        executions.push(calc::ExecutionFact {
            execution_id: d.source.source_execution_id.clone(),
            facts_sha256: d.source.source_rows_sha256.clone(),
            attempts,
            original_settled_debit_nano_usd: d.contribution.spent_nano_usd,
            original_effective_hold_nano_usd: d.contribution.reserved_nano_usd,
        });
    }
    if seen != expected {
        return Err(corrupt("exposure source inventory is incomplete"));
    }
    executions.sort_by(|a, b| a.execution_id.cmp(&b.execution_id));
    Ok(calc::SourceInventory {
        schema_version: 1,
        binding: calc::SourceBinding {
            source_authority_sha256: h.document.source_authority_sha256,
            snapshot_sha256: h.document.source_original_sha256,
            source_head_sha256: h.document.source_head,
            source_sequence: h.document.source_sequence,
            inventory_sha256: digest(&b.obligations)?,
        },
        executions,
    })
}
fn report(d: &ExposureData) -> Result<calc::ExposureReport, LabError> {
    let q = account(calc::calculate(&d.source, &d.groups, Some(&d.margin_state)))?;
    if q.state() != &d.margin_state {
        return Err(corrupt("retained exposure margin differs"));
    }
    Ok(q)
}
pub fn current(r: &impl StateReader) -> Result<Option<(Entity, Entity, ExposureData)>, LabError> {
    let Some((_, h)) = handoff::current(r)? else {
        return Ok(None);
    };
    let Some(pointer) = read(r, &key("inherited_exposure_current", &h.handoff_id))? else {
        return Ok(None);
    };
    let p: CurrentData = parse_stored(&pointer.data)?;
    if p.handoff_id != h.handoff_id {
        return Err(corrupt("exposure pointer differs"));
    }
    let entity = required(r, &key("inherited_exposure", &p.mapping_sha256))?;
    let d: ExposureData = parse_stored(&entity.data)?;
    if entity.version != 1
        || d.mapping_sha256 != p.mapping_sha256
        || d.document.handoff_id != h.handoff_id
        || digest(&d.document)? != d.mapping_sha256
    {
        return Err(corrupt("retained exposure identity differs"));
    }
    report(&d)?;
    Ok(Some((pointer, entity, d)))
}
pub fn decide(c: &Envelope, r: &impl StateReader, e: &Evidence) -> Result<Transition, LabError> {
    let b = capture(c, r)?;
    if b != e.bindings {
        return Err(conflict("exposure snapshot changed"));
    }
    let q = request(c)?;
    let source = source_inventory(&b)?;
    let h: handoff::HandoffData = parse_stored(&b.opening.data)?;
    if e.document.schema_version != 1
        || e.document.profile != "inherited_exposure_mapping_v1"
        || e.document.handoff_id != h.handoff_id
        || e.document.source_inventory_sha256 != digest(&source)?
        || digest(&e.document)? != q.mapping_sha256
        || e.document.groups.len() != e.groups.len()
    {
        return Err(invalid("exposure document identity differs"));
    }
    if !matches!(
        e.producer_profile.as_str(),
        PRODUCTION_PROFILE | FIXTURE_PROFILE
    ) {
        return Err(invalid("unsupported exposure producer"));
    }
    for (s, g) in e.document.groups.iter().zip(&e.groups) {
        if s.group_id != g.group_id || s.execution_ids != g.execution_ids || s.members != g.members
        {
            return Err(invalid("exposure membership differs"));
        }
        if e.producer_profile == PRODUCTION_PROFILE
            && (s.fact_sha256.is_some()
                || !matches!(
                    &g.disposition,
                    calc::Disposition::Unsupported {
                        reason: calc::UnsupportedReason::MissingBoundEvidence,
                        ..
                    }
                ))
        {
            return Err(invalid("retained evidence cannot supply financial bounds"));
        }
    }
    let previous = b
        .previous
        .as_ref()
        .map(|e| parse_stored::<ExposureData>(&e.data))
        .transpose()?;
    if let Some(p) = &previous {
        report(p)?;
    }
    let calculated = account(calc::calculate(
        &source,
        &e.groups,
        previous.as_ref().map(|d| &d.margin_state),
    ))?;
    let mut budget: execution::BudgetData = parse_stored(&b.budget.data)?;
    let original = budget.totals.clone();
    budget.totals = account(calculated.apply_margin_increment(&budget.totals))?;
    let d = ExposureData {
        mapping_sha256: q.mapping_sha256.clone(),
        document: e.document.clone(),
        producer_profile: e.producer_profile.clone(),
        source,
        groups: e.groups.clone(),
        margin_state: calculated.state().clone(),
        private_objects: e.private_objects.clone(),
    };
    let cp = to_value(&CurrentData {
        handoff_id: h.handoff_id.clone(),
        mapping_sha256: q.mapping_sha256.clone(),
    })?;
    let mut writes = vec![
        created("inherited_exposure", &q.mapping_sha256, to_value(&d)?),
        match b.current {
            Some(p) => changed(p, cp)?,
            None => created("inherited_exposure_current", &h.handoff_id, cp),
        },
    ];
    if original != budget.totals {
        writes.push(changed(b.budget, to_value(&budget)?)?);
    }
    let mut seen = BTreeSet::new();
    for object in &e.private_objects {
        validate_digest(&object.sha256)?;
        if object.bytes > 128 * 1024 * 1024 || !seen.insert(&object.sha256) {
            return Err(invalid("exposure private object bounds differ"));
        }
        let k = key("private_archive", &object.sha256);
        let data = json!({"sha256":object.sha256,"bytes":object.bytes,"classification":"legacy_private_archive_v1"});
        if let Some(old) = read(r, &k)? {
            if old.data != data {
                return Err(conflict("exposure private classification differs"));
            }
        } else {
            writes.push(created("private_archive", &object.sha256, data));
        }
    }
    Ok(Transition {
        writes,
        outcome: json!({"mapping_sha256":q.mapping_sha256,"handoff_id":h.handoff_id,"margin_increase_nano_usd":calculated.margin_increase_nano_usd(),"retained_supplement_nano_usd":calculated.retained_supplement_nano_usd(),"original_settled_debit_nano_usd":calculated.original_settled_debit_nano_usd(),"original_effective_hold_nano_usd":calculated.original_effective_hold_nano_usd(),"current_mapping_recorded":true,"financial_qualification":false,"dispatch_authorized":false,"holds_released":false,"settled":false}),
    })
}
pub fn is_new_work(t: &str) -> bool {
    matches!(
        t,
        "execution.scope_admit"
            | "execution.submit"
            | "admin_registry.scope_admit"
            | "execution.recover"
            | "attempt.claim"
            | "attempt.consume_start"
            | "remote.worker_start"
            | "remote_tiny.prepare_worker"
            | "remote_tiny.compute_start"
            | "remote_sandbox.bootstrap_consume"
            | "experiment.permit_admit"
            | "investigator.experiment_submit"
    )
}
/// No clock in the core. The Store verifies this interval against its own clock
/// at commit; the retained observation time is replayed rather than refreshed.
pub fn new_work_window(
    r: &impl StateReader,
    c: &Envelope,
) -> Result<Option<AdmissionWindow>, LabError> {
    if let Some(window) = crate::calibration_funding::selected(r, c)? { return Ok(Some(window)); }
    if let Some((from,until))=crate::olmo_setup::window(c,r)? {
        return Ok(Some(AdmissionWindow::OlmoSetup{from,until}));
    }
    if !is_new_work(&c.command_type) {
        return Ok(None);
    }
    if let Some((from,until)) = crate::olmo_funding::selected(c,r)? {
        return Ok(Some(AdmissionWindow::OlmoGpu {from,until}));
    }
    if let Some(d) = crate::reserved_paid::selected(c, r)? {
        return Ok(Some(AdmissionWindow::ReservedPaidOperation {
            enrollment_id: d.enrollment_id,
            valid_from_unix_seconds: d.document.valid_from_unix_seconds,
            valid_until_unix_seconds: d.document.valid_until_unix_seconds,
        }));
    }
    if let Some(d) = crate::sandbox::selected(c, r)? {
        return Ok(Some(AdmissionWindow::ReservedPaidSandbox {
            enrollment_id: d.enrollment_id,
            valid_from_unix_seconds: d.document.valid_from_unix_seconds,
            valid_until_unix_seconds: d.document.valid_until_unix_seconds,
        }));
    }
    if handoff::current(r)?.is_none() {
        return Ok(None);
    }
    if let Some((_, data)) = crate::existing_host::selected(c, r)? {
        return Ok(Some(AdmissionWindow::ExistingHostLocal {
            policy_sha256: data.policy_sha256,
            valid_from_unix_seconds: data.document.valid_from_unix_seconds,
            valid_until_unix_seconds: data.document.valid_until_unix_seconds,
        }));
    }
    // A qualified staged local lease is not a financial exposure bound. The
    // selector enforces exact current policy, activation, scope and CAS; errors
    // must propagate rather than falling through to unrelated authority.
    if let Some((_, data)) = crate::existing_host::staged::runtime::selected(c, r)? {
        let policy = &data.document.window_policy;
        return Ok(Some(AdmissionWindow::ExistingHostLocal {
            policy_sha256: data.policy_sha256,
            valid_from_unix_seconds: policy.valid_from_unix_seconds,
            valid_until_unix_seconds: policy.valid_until_unix_seconds,
        }));
    }
    if crate::operating_policy::local_tiny_selected(c, r)? {
        // This policy stays current until replaced or revoked. The fixed
        // worker separately requires fresh resource and publication checks.
        return Ok(None);
    }
    let (p, e, d) = current(r)?
        .ok_or_else(|| conflict("inherited exposure record is required for new work"))?;
    supplied(c, r)?;
    cas(c, &p)?;
    cas(c, &e)?;
    let (_, h) = handoff::current(r)?.ok_or_else(|| corrupt("opening disappeared"))?;
    require_precondition(c, &key("budget", &h.document.budget_id))?;
    let mut from = 0;
    let mut until = u64::MAX;
    if d.groups.is_empty() {
        return Err(conflict("empty inherited exposure cannot qualify new work"));
    }
    for g in &d.groups {
        match &g.disposition {
            calc::Disposition::Bound { fact } => {
                from = from.max(fact.valid_from_unix_seconds);
                until = until.min(fact.valid_until_unix_seconds)
            }
            calc::Disposition::Unsupported { .. } => {
                return Err(conflict("inherited exposure remains unsupported"))
            }
        }
    }
    if from >= until {
        return Err(conflict(
            "inherited exposure bounds have no common validity",
        ));
    }
    Ok(Some(AdmissionWindow::Financial(Window {
        mapping_sha256: d.mapping_sha256,
        valid_from_unix_seconds: from,
        valid_until_unix_seconds: until,
    })))
}
pub fn check_time(window: &AdmissionWindow, now: u64) -> Result<(), LabError> {
    let (from, until) = match window {
        AdmissionWindow::Financial(w) => (w.valid_from_unix_seconds, w.valid_until_unix_seconds),
        AdmissionWindow::Calibration {from,until} => (*from,*until),
        AdmissionWindow::OlmoSetup {from,until} | AdmissionWindow::OlmoGpu {from,until} => (*from,*until),
        AdmissionWindow::ReservedPaidOperation { valid_from_unix_seconds, valid_until_unix_seconds, .. } =>
            (*valid_from_unix_seconds, *valid_until_unix_seconds),
        AdmissionWindow::ExistingHostLocal {
            valid_from_unix_seconds,
            valid_until_unix_seconds,
            ..
        } => (*valid_from_unix_seconds, *valid_until_unix_seconds),
        AdmissionWindow::ReservedPaidSandbox {
            valid_from_unix_seconds,
            valid_until_unix_seconds,
            ..
        } => (*valid_from_unix_seconds, *valid_until_unix_seconds),
    };
    if now < from || now >= until {
        Err(conflict("inherited exposure bound is not current"))
    } else {
        Ok(())
    }
}
