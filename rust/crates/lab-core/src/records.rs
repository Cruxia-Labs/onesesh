//! Durable scientific publications and review obligations. Dependency traversal
//! belongs exclusively to sagrada-lab; this reducer commits its verified result.
//! Neither publication nor review changes execution, accounting or native truth.
use super::*;
use crate::{evaluation, models::ArtifactIdentity, science};

pub const PROFILE: &str = "durable_scientific_records_v1";
pub const SEMANTICS: &str = "sagrada-lab.dependent-reassessment.v1";
pub const MAX_RECORDS: usize = 256;
pub const MAX_DEPENDENCIES: usize = 32;
pub const MAX_CHANGED: usize = 8;
pub const MAX_OPEN_REVIEWS: usize = 16;
pub const MAX_DOCUMENT_BYTES: usize = 128 * 1024;
pub const LIMITATIONS: [&str; 3] = [
    "A review obligation is not falsity, retraction or a claim of scientific validity.",
    "Typed dependencies are notification paths, never automatically promoted to logical entailment.",
    "Publications and reviews confer no execution, spending, artifact grant or automatic delivery authority.",
];
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum RecordKind {
    Observation,
    Hypothesis,
    Interpretation,
    Contradiction,
    Decision,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    MechanicallyCaptured,
    Declared,
    Inferred,
    Unknown,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Dependency {
    pub record_id: String,
    pub version: u64,
    pub kind: DependencyKind,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Source {
    Artifact {
        grant_id: String,
    },
    AcceptedEvaluation {
        evaluation_id: String,
        evaluation_version: u64,
        grant_id: String,
    },
    NativeConcept {
        preparation_id: String,
        preparation_version: u64,
        concept_id: String,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordDocument {
    pub schema_version: u32,
    pub kind: RecordKind,
    pub statement: String,
    pub sources: Vec<Source>,
    pub dependencies: Vec<Dependency>,
    pub revises: Option<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Disposition {
    AcknowledgedNoChange,
    Superseded,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReviewDecision {
    pub schema_version: u32,
    pub disposition: Disposition,
    pub rationale: String,
    pub superseding_record_id: Option<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RegistryData {
    pub investigation_id: String,
    pub record_ids: Vec<String>,
}

pub(crate) fn registry_data(entity: Option<&Entity>, investigation: &str) -> Result<RegistryData, LabError> {
    let Some(entity) = entity else {
        return Ok(RegistryData { investigation_id: investigation.into(), record_ids: Vec::new() });
    };
    let data: RegistryData = parse_stored(&entity.data)?;
    if data.investigation_id != investigation {
        return Err(corrupt("record registry identity differs"));
    }
    ids(&data.record_ids, MAX_RECORDS)?;
    if !data.record_ids.windows(2).all(|pair| pair[0] < pair[1]) {
        return Err(corrupt("record registry order differs"));
    }
    Ok(data)
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RecordData {
    pub record_id: String,
    pub investigation_id: String,
    pub document: ArtifactIdentity,
    pub kind: RecordKind,
    pub sources: Vec<Source>,
    pub dependencies: Vec<Dependency>,
    pub revises: Option<String>,
    pub grant_bindings: Vec<science::GrantBinding>,
    pub scientific_validity_established: bool,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReviewStateData {
    pub record_id: String,
    pub open_review_ids: Vec<String>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reason {
    pub changed_record_id: String,
    pub via_record_id: String,
    pub dependency_kind: DependencyKind,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Affected {
    pub record_id: String,
    pub prior_needs_reassessment: bool,
    pub status: String,
    pub reasons: Vec<Reason>,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AssessmentData {
    pub assessment_id: String,
    pub investigation_id: String,
    pub registry_version: u64,
    pub changed_record_ids: Vec<String>,
    pub input: ArtifactIdentity,
    pub report: ArtifactIdentity,
    pub semantics_version: String,
    pub affected_record_ids: Vec<String>,
    pub reason: Option<ArtifactIdentity>,
    pub reason_grants: Vec<science::GrantBinding>,
    pub limitations: Vec<String>,
}
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    Open,
    Closed,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReviewData {
    pub review_id: String,
    pub investigation_id: String,
    pub record_id: String,
    pub assessment_id: String,
    pub report_sha256: String,
    pub reasons: Vec<Reason>,
    pub status: ReviewStatus,
    pub decision: Option<ArtifactIdentity>,
    pub disposition: Option<Disposition>,
    pub superseding_record_id: Option<String>,
    pub decision_grants: Vec<science::GrantBinding>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Publish {
    pub record_id: String,
    pub investigation_id: String,
    pub document_sha256: String,
    pub grant_ids: Vec<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reassess {
    pub assessment_id: String,
    pub investigation_id: String,
    pub changed_record_ids: Vec<String>,
    pub reason_sha256: String,
    pub grant_ids: Vec<String>,
}
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Review {
    pub review_id: String,
    pub decision_sha256: String,
    pub grant_ids: Vec<String>,
}
#[derive(Clone, Debug)]
pub enum Command {
    Publish(Publish),
    Reassess(Reassess),
    Review(Review),
}
#[derive(Clone, Debug, PartialEq)]
pub struct Snapshot {
    pub investigation_id: String,
    pub registry: RegistryData,
    pub registry_version: u64,
    pub entities: BTreeMap<String, Option<Entity>>,
}
impl StateReader for Snapshot {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.entities.get(key).cloned().flatten())
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Plan {
    pub publication: Option<RecordData>,
    pub changed_record_ids: Vec<String>,
    pub assessment_id: Option<String>,
    pub reason: Option<ArtifactIdentity>,
    pub grants: Vec<science::GrantBinding>,
    pub review: Option<ReviewData>,
    pub decision: Option<ReviewDecision>,
    pub decision_artifact: Option<ArtifactIdentity>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssessmentEvidence {
    pub input: ArtifactIdentity,
    pub report: ArtifactIdentity,
    pub semantics_version: String,
    pub affected: Vec<Affected>,
    pub unchanged_record_ids: Vec<String>,
}
#[derive(Clone, Debug, PartialEq)]
pub struct Evidence {
    pub snapshot: Snapshot,
    pub plan: Plan,
    pub document: Option<RecordDocument>,
    pub decision: Option<ReviewDecision>,
    pub assessment: Option<AssessmentEvidence>,
}

fn id(value: &str) -> Result<(), LabError> {
    validate_id(value)?;
    if value.len() > 120 {
        return Err(invalid("scientific record identifier exceeds 120 bytes"));
    }
    Ok(())
}
fn ids(values: &[String], max: usize) -> Result<(), LabError> {
    if values.len() > max {
        return Err(invalid("scientific record list exceeds profile bound"));
    }
    let mut seen = BTreeSet::new();
    for v in values {
        id(v)?;
        if !seen.insert(v) {
            return Err(invalid("scientific record IDs repeat"));
        }
    }
    Ok(())
}
fn grants(values: &[String]) -> Result<(), LabError> {
    if values.is_empty() {
        return Err(invalid("publication requires exact artifact grants"));
    }
    ids(values, science::MAX_GRANTS)
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, "record.publish" | "record.reassess" | "record.review")
}
pub fn parse(command: &Envelope) -> Result<Command, LabError> {
    Ok(match command.command_type.as_str() {
        "record.publish" => {
            let p: Publish = payload(&command.payload)?;
            id(&p.record_id)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.document_sha256)?;
            grants(&p.grant_ids)?;
            Command::Publish(p)
        }
        "record.reassess" => {
            let p: Reassess = payload(&command.payload)?;
            id(&p.assessment_id)?;
            validate_id(&p.investigation_id)?;
            validate_digest(&p.reason_sha256)?;
            grants(&p.grant_ids)?;
            ids(&p.changed_record_ids, MAX_CHANGED)?;
            if p.changed_record_ids.is_empty() {
                return Err(invalid("reassessment requires a changed record"));
            }
            Command::Reassess(p)
        }
        "record.review" => {
            let p: Review = payload(&command.payload)?;
            id(&p.review_id)?;
            validate_digest(&p.decision_sha256)?;
            grants(&p.grant_ids)?;
            Command::Review(p)
        }
        _ => return Err(invalid("unsupported scientific record command")),
    })
}
pub fn validate(command: &Envelope) -> Result<(), LabError> {
    parse(command).map(|_| ())
}
pub fn revision_assessment_id(record_id: &str) -> String {
    format!(
        "revision-{:x}",
        Sha256::digest(format!("scientific-record-revision-v1\0{record_id}").as_bytes())
    )
}
pub fn review_id(assessment: &str, record: &str) -> String {
    format!(
        "review-{:x}",
        Sha256::digest(format!("scientific-review-v1\0{assessment}\0{record}").as_bytes())
    )
}
fn record(reader: &impl StateReader, identifier: &str) -> Result<(Entity, RecordData), LabError> {
    let e = required(reader, &key("scientific_record", identifier))?;
    let d: RecordData = parse_stored(&e.data)?;
    if e.version != 1 || d.record_id != identifier || d.scientific_validity_established {
        return Err(corrupt("immutable scientific record differs"));
    }
    Ok((e, d))
}
pub(crate) fn review_state(
    reader: &impl StateReader,
    identifier: &str,
) -> Result<(Entity, ReviewStateData), LabError> {
    let e = required(reader, &key("scientific_review_state", identifier))?;
    let d: ReviewStateData = parse_stored(&e.data)?;
    ids(&d.open_review_ids, MAX_OPEN_REVIEWS)?;
    if d.record_id != identifier {
        return Err(corrupt("scientific review-state identity differs"));
    }
    Ok((e, d))
}
pub(crate) fn review(
    reader: &impl StateReader,
    identifier: &str,
) -> Result<(Entity, ReviewData), LabError> {
    let e = required(reader, &key("scientific_review", identifier))?;
    let d: ReviewData = parse_stored(&e.data)?;
    if d.review_id != identifier || review_id(&d.assessment_id, &d.record_id) != identifier {
        return Err(corrupt("scientific review identity differs"));
    }
    Ok((e, d))
}
/// Snapshot includes only this investigation's bounded current graph and exact
/// command CAS entities. It never scans historical events or reads content.
pub fn snapshot(command: &Envelope, reader: &impl StateReader) -> Result<Snapshot, LabError> {
    validate_envelope(command)?;
    let command_data = parse(command)?;
    for (k, v) in &command.preconditions {
        if read(reader, k)?.map_or(0, |e| e.version) != *v {
            return Err(conflict("record precondition changed"));
        }
    }
    let investigation_id = match &command_data {
        Command::Publish(p) => p.investigation_id.clone(),
        Command::Reassess(p) => p.investigation_id.clone(),
        Command::Review(p) => {
            let (e, d) = review(reader, &p.review_id)?;
            require_precondition(command, &e.key)?;
            if d.status != ReviewStatus::Open {
                return Err(conflict("review already closed"));
            }
            d.investigation_id
        }
    };
    investigation(reader, &investigation_id)?;
    let registry_key = key("scientific_registry", &investigation_id);
    require_precondition(command, &registry_key)?;
    let registry_entity = read(reader, &registry_key)?;
    if registry_entity.is_none() && !matches!(command_data, Command::Publish(_)) {
        return Err(conflict("scientific registry does not exist"));
    }
    let registry_version = registry_entity.as_ref().map_or(0, |e| e.version);
    let registry = registry_data(registry_entity.as_ref(), &investigation_id)?;
    let mut entities = BTreeMap::new();
    for k in command.preconditions.keys() {
        entities.insert(k.clone(), read(reader, k)?);
    }
    entities.insert(registry_key, registry_entity);
    for identifier in &registry.record_ids {
        let (e, d) = record(reader, identifier)?;
        if d.investigation_id != investigation_id {
            return Err(corrupt("record registry crosses investigation"));
        }
        entities.insert(e.key.clone(), Some(e));
        let (e, s) = review_state(reader, identifier)?;
        entities.insert(e.key.clone(), Some(e));
        for review_id in s.open_review_ids {
            let (e, r) = review(reader, &review_id)?;
            if r.status != ReviewStatus::Open
                || r.record_id != *identifier
                || r.investigation_id != investigation_id
            {
                return Err(corrupt("open review index differs"));
            }
            entities.insert(e.key.clone(), Some(e));
        }
    }
    match &command_data {
        Command::Publish(p) => {
            require_precondition(command, &key("scientific_record", &p.record_id))?;
            absent(reader, &key("scientific_record", &p.record_id))?;
            if registry.record_ids.len() == MAX_RECORDS {
                return Err(conflict("scientific registry capacity exhausted"));
            }
        }
        Command::Reassess(p) => {
            require_precondition(command, &key("scientific_assessment", &p.assessment_id))?;
            absent(reader, &key("scientific_assessment", &p.assessment_id))?;
        }
        Command::Review(_) => {}
    }
    // Security markers are captured independently of caller CAS keys. An
    // omitted marker must never look like absence in this frozen reader.
    let mut protected = BTreeSet::new();
    let owned = match &command_data {
        Command::Publish(p) => &p.document_sha256,
        Command::Reassess(p) => &p.reason_sha256,
        Command::Review(p) => &p.decision_sha256,
    };
    protected.insert(owned.clone());
    for entity in entities.values().flatten() {
        if entity.kind == "scientific_grant" {
            let grant: science::GrantData = parse_stored(&entity.data)?;
            protected.insert(grant.artifact_sha256);
        }
        if entity.kind == "scientific_preparation" {
            let prep: science::PreparationData = parse_stored(&entity.data)?;
            if let Some(hash) = prep.result_history_sha256 {
                protected.insert(hash);
            }
        }
        if entity.kind == "scientific_record" {
            let record: RecordData = parse_stored(&entity.data)?;
            protected.insert(record.document.sha256);
            for grant in record.grant_bindings {
                protected.insert(grant.artifact_sha256);
            }
        }
    }
    entities.extend(crate::disclosure::capture_requirements(reader, protected)?);
    Ok(Snapshot {
        investigation_id,
        registry,
        registry_version,
        entities,
    })
}
fn add_grant(
    command: &Envelope,
    reader: &impl StateReader,
    investigation: &str,
    grant_id: &str,
    expected: Option<&science::GrantBinding>,
    out: &mut BTreeMap<String, science::GrantBinding>,
) -> Result<(), LabError> {
    let (e, d) = science::scientific_grant(reader, grant_id)?;
    require_precondition(command, &e.key)?;
    crate::disclosure::require_disclosable(reader, &d.artifact_sha256)?;
    let b = science::GrantBinding {
        grant_id: grant_id.into(),
        artifact_sha256: d.artifact_sha256,
        version: e.version,
    };
    if !d.active || d.investigation_id != investigation || expected.is_some_and(|v| v != &b) {
        return Err(conflict("scientific record grant revoked or changed"));
    }
    out.insert(grant_id.into(), b);
    if out.len() > science::MAX_GRANTS {
        return Err(conflict("scientific record inherited grant bound"));
    }
    Ok(())
}
fn selected_grants(
    command: &Envelope,
    reader: &impl StateReader,
    investigation: &str,
    grant_ids: &[String],
    owned_hash: &str,
) -> Result<BTreeMap<String, science::GrantBinding>, LabError> {
    let mut out = BTreeMap::new();
    for identifier in grant_ids {
        add_grant(command, reader, investigation, identifier, None, &mut out)?;
    }
    if !out.values().any(|g| g.artifact_sha256 == owned_hash) {
        return Err(conflict("exact record artifact lacks an admitted grant"));
    }
    Ok(out)
}
fn source_checks(
    command: &Envelope,
    reader: &impl StateReader,
    investigation: &str,
    sources: &[Source],
    out: &mut BTreeMap<String, science::GrantBinding>,
) -> Result<(), LabError> {
    for source in sources {
        match source {
            Source::Artifact { grant_id } => {
                if !out.contains_key(grant_id) {
                    return Err(conflict("artifact source grant not selected"));
                }
            }
            Source::AcceptedEvaluation {
                evaluation_id,
                evaluation_version,
                grant_id,
            } => {
                let entity = required(reader, &key("accepted_evaluation", evaluation_id))?;
                require_precondition(command, &entity.key)?;
                let data: evaluation::AcceptedEvaluationData = parse_stored(&entity.data)?;
                evaluation::validate_accepted(&data)?;
                let index = required(reader, &evaluation::source_key(&data.collection_id))?;
                require_precondition(command, &index.key)?;
                let s: evaluation::EvaluationSourceData = parse_stored(&index.data)?;
                if entity.version != *evaluation_version
                    || entity.version != 1
                    || data.investigation_id != investigation
                    || data.evaluation_id != *evaluation_id
                    || s.evaluation_id != *evaluation_id
                    || s.collection_id != data.collection_id
                    || s.predictions_sha256 != data.predictions.sha256
                    || s.report_sha256 != data.report.sha256
                    || out
                        .get(grant_id)
                        .is_none_or(|g| g.artifact_sha256 != data.report.sha256)
                {
                    return Err(conflict(
                        "accepted evaluation source does not match exact report grant",
                    ));
                }
            }
            Source::NativeConcept {
                preparation_id,
                preparation_version,
                ..
            } => {
                let (e, p) = science::scientific_preparation(reader, preparation_id)?;
                require_precondition(command, &e.key)?;
                if e.version != *preparation_version
                    || p.status != science::PreparationStatus::Activated
                    || p.investigation_id != investigation
                {
                    return Err(conflict(
                        "native source is not an exact activated preparation",
                    ));
                }
                crate::disclosure::require_disclosable(
                    reader,
                    p.result_history_sha256
                        .as_deref()
                        .ok_or_else(|| corrupt("activated native history absent"))?,
                )?;
                for binding in p.grant_bindings {
                    add_grant(
                        command,
                        reader,
                        investigation,
                        &binding.grant_id,
                        Some(&binding),
                        out,
                    )?;
                }
            }
        }
    }
    Ok(())
}
pub fn validate_document(d: &RecordDocument) -> Result<(), LabError> {
    if d.schema_version != 1
        || d.statement.is_empty()
        || d.statement.len() > 32768
        || d.sources.len() > 32
        || d.dependencies.len() > MAX_DEPENDENCIES
    {
        return Err(invalid("record document exceeds profile"));
    }
    let mut seen = BTreeSet::new();
    for dep in &d.dependencies {
        id(&dep.record_id)?;
        if dep.version != 1 || !seen.insert(&dep.record_id) {
            return Err(invalid("record dependency identity differs"));
        }
    }
    if let Some(previous) = &d.revises {
        id(previous)?;
    }
    for source in &d.sources {
        match source {
            Source::Artifact { grant_id } => validate_id(grant_id)?,
            Source::AcceptedEvaluation {
                evaluation_id,
                evaluation_version,
                grant_id,
            } => {
                validate_id(evaluation_id)?;
                validate_id(grant_id)?;
                if *evaluation_version != 1 {
                    return Err(invalid("accepted evaluation version differs"));
                }
            }
            Source::NativeConcept {
                preparation_id,
                preparation_version,
                concept_id,
            } => {
                validate_id(preparation_id)?;
                if *preparation_version == 0
                    || concept_id.len() != 36
                    || !concept_id
                        .bytes()
                        .all(|v| v.is_ascii_hexdigit() || v == b'-')
                {
                    return Err(invalid("native source identity differs"));
                }
            }
        }
    }
    Ok(())
}
pub fn validate_decision(d: &ReviewDecision) -> Result<(), LabError> {
    if d.schema_version != 1 || d.rationale.is_empty() || d.rationale.len() > 32768 {
        return Err(invalid("review decision exceeds profile"));
    }
    match (d.disposition, &d.superseding_record_id) {
        (Disposition::AcknowledgedNoChange, None) => {}
        (Disposition::Superseded, Some(v)) => id(v)?,
        _ => return Err(invalid("review disposition and successor differ")),
    }
    Ok(())
}
fn artifact(hash: &str, size: u64) -> Result<ArtifactIdentity, LabError> {
    validate_digest(hash)?;
    if size == 0 || size > MAX_DOCUMENT_BYTES as u64 {
        return Err(invalid("record document byte bound"));
    }
    Ok(ArtifactIdentity {
        sha256: hash.into(),
        size_bytes: size,
    })
}
/// Plan identity and current access are validated without computing dependency
/// reachability. Store supplies the exact shared-library traversal separately.
pub fn plan(
    command: &Envelope,
    reader: &Snapshot,
    document: Option<&RecordDocument>,
    decision: Option<&ReviewDecision>,
    document_bytes: u64,
) -> Result<Plan, LabError> {
    let mut p = Plan {
        publication: None,
        changed_record_ids: vec![],
        assessment_id: None,
        reason: None,
        grants: vec![],
        review: None,
        decision: None,
        decision_artifact: None,
    };
    match parse(command)? {
        Command::Publish(c) => {
            let d = document.ok_or_else(|| invalid("owned record document missing"))?;
            validate_document(d)?;
            let mut bound = selected_grants(
                command,
                reader,
                &reader.investigation_id,
                &c.grant_ids,
                &c.document_sha256,
            )?;
            source_checks(
                command,
                reader,
                &reader.investigation_id,
                &d.sources,
                &mut bound,
            )?;
            let mut changed = BTreeSet::new();
            if let Some(previous) = &d.revises {
                let (_, old) = record(reader, previous)?;
                if old.investigation_id != c.investigation_id {
                    return Err(conflict(
                        "revision predecessor belongs to another investigation",
                    ));
                }
                changed.insert(previous.clone());
            }
            for dep in &d.dependencies {
                let (e, old) = record(reader, &dep.record_id)?;
                if e.version != dep.version
                    || old.investigation_id != c.investigation_id
                    || dep.record_id == c.record_id
                {
                    return Err(conflict("record dependency version or owner differs"));
                }
                for g in &old.grant_bindings {
                    add_grant(
                        command,
                        reader,
                        &c.investigation_id,
                        &g.grant_id,
                        Some(g),
                        &mut bound,
                    )?;
                }
                let (_, review) = review_state(reader, &dep.record_id)?;
                let superseded = reader.registry.record_ids.iter().any(|v| {
                    record(reader, v)
                        .is_ok_and(|(_, r)| r.revises.as_deref() == Some(dep.record_id.as_str()))
                });
                if !review.open_review_ids.is_empty() || superseded {
                    changed.insert(dep.record_id.clone());
                }
            }
            if changed.len() > MAX_CHANGED {
                return Err(conflict("publication has too many changed support roots"));
            }
            p.changed_record_ids = changed.into_iter().collect();
            if !p.changed_record_ids.is_empty() {
                p.assessment_id = Some(revision_assessment_id(&c.record_id));
            }
            p.publication = Some(RecordData {
                record_id: c.record_id,
                investigation_id: c.investigation_id,
                document: artifact(&c.document_sha256, document_bytes)?,
                kind: d.kind,
                sources: d.sources.clone(),
                dependencies: d.dependencies.clone(),
                revises: d.revises.clone(),
                grant_bindings: bound.into_values().collect(),
                scientific_validity_established: false,
            });
        }
        Command::Reassess(c) => {
            for v in &c.changed_record_ids {
                let (_, r) = record(reader, v)?;
                if r.investigation_id != c.investigation_id {
                    return Err(conflict("changed record belongs to another investigation"));
                }
            }
            p.changed_record_ids = c.changed_record_ids;
            p.changed_record_ids.sort();
            p.assessment_id = Some(c.assessment_id);
            p.reason = Some(artifact(&c.reason_sha256, document_bytes)?);
            p.grants = selected_grants(
                command,
                reader,
                &reader.investigation_id,
                &c.grant_ids,
                &c.reason_sha256,
            )?
            .into_values()
            .collect();
        }
        Command::Review(c) => {
            let (_, r) = review(reader, &c.review_id)?;
            if r.status != ReviewStatus::Open {
                return Err(conflict("review not open"));
            }
            let d = decision.ok_or_else(|| invalid("owned review decision missing"))?;
            validate_decision(d)?;
            let mut bound = selected_grants(
                command,
                reader,
                &reader.investigation_id,
                &c.grant_ids,
                &c.decision_sha256,
            )?;
            if let Some(next) = &d.superseding_record_id {
                let (_, r2) = record(reader, next)?;
                if r2.investigation_id != r.investigation_id
                    || r2.revises.as_deref() != Some(r.record_id.as_str())
                {
                    return Err(conflict("review successor does not revise target"));
                }
                for g in &r2.grant_bindings {
                    add_grant(
                        command,
                        reader,
                        &r.investigation_id,
                        &g.grant_id,
                        Some(g),
                        &mut bound,
                    )?;
                }
            }
            p.review = Some(r);
            p.decision = Some(d.clone());
            p.decision_artifact = Some(artifact(&c.decision_sha256, document_bytes)?);
            p.grants = bound.into_values().collect();
        }
    }
    Ok(p)
}
pub fn graph(snapshot: &Snapshot, plan: &Plan) -> Result<Vec<(RecordData, bool)>, LabError> {
    let mut out = Vec::new();
    for id in &snapshot.registry.record_ids {
        let (_, r) = record(snapshot, id)?;
        let (_, s) = review_state(snapshot, id)?;
        out.push((r, !s.open_review_ids.is_empty()));
    }
    if let Some(record) = &plan.publication {
        out.push((record.clone(), false));
    }
    out.sort_by(|a, b| a.0.record_id.cmp(&b.0.record_id));
    Ok(out)
}
/// Native references were verified against the exact activated history at
/// publication. Its disclosure restriction can still change later; a record's
/// bytes and all derived aliases must retain that exact history dependency.
fn native_history_dependencies(
    reader: &impl StateReader,
    record: &RecordData,
) -> Result<Vec<String>, LabError> {
    let mut out = BTreeSet::new();
    for source in &record.sources {
        if let Source::NativeConcept {
            preparation_id,
            preparation_version,
            ..
        } = source
        {
            let (entity, preparation) = science::scientific_preparation(reader, preparation_id)?;
            if entity.version != *preparation_version
                || preparation.status != science::PreparationStatus::Activated
                || preparation.investigation_id != record.investigation_id
            {
                return Err(conflict("native record source identity changed"));
            }
            out.insert(
                preparation
                    .result_history_sha256
                    .ok_or_else(|| corrupt("activated native history absent"))?,
            );
        }
    }
    Ok(out.into_iter().collect())
}
pub fn current_record_access(
    reader: &impl StateReader,
    record_id: &str,
) -> Result<(Entity, RecordData), LabError> {
    let (e, r) = record(reader, record_id)?;
    crate::disclosure::require_disclosable(reader, &r.document.sha256)?;
    for hash in native_history_dependencies(reader, &r)? {
        crate::disclosure::require_disclosable(reader, &hash)?;
    }
    for b in &r.grant_bindings {
        let (v, g) = science::scientific_grant(reader, &b.grant_id)?;
        crate::disclosure::require_disclosable(reader, &b.artifact_sha256)?;
        if !g.active
            || g.investigation_id != r.investigation_id
            || v.version != b.version
            || g.artifact_sha256 != b.artifact_sha256
        {
            return Err(conflict("record content source revoked or changed"));
        }
    }
    Ok((e, r))
}

pub struct OpenReview {
    pub review: ReviewData,
    pub reason_source: Option<science::GrantBinding>,
    pub trigger_record_id: Option<String>,
}

/// Resolve one still-open obligation using the episode's current registry and grants.
/// Only the record identifiers on this review's paths may enter its read projection.
pub fn current_open_review(
    reader: &impl StateReader,
    registry: &RegistryData,
    record_id: &str,
    review_id: &str,
) -> Result<OpenReview, LabError> {
    let unavailable = || LabError::NotFound("episode review unavailable".into());
    let check_record = |id: &str| {
        if registry.record_ids.binary_search_by(|v| v.as_str().cmp(id)).is_err() {
            return Err(unavailable());
        }
        let (_, item) = current_record_access(reader, id)?;
        if item.investigation_id != registry.investigation_id {
            return Err(unavailable());
        }
        Ok(())
    };
    check_record(record_id)?;
    let (_, state) = review_state(reader, record_id)?;
    if !state.open_review_ids.iter().any(|id| id == review_id) {
        return Err(unavailable());
    }
    let (_, review) = review(reader, review_id)?;
    if review.status != ReviewStatus::Open || review.record_id != record_id
        || review.investigation_id != registry.investigation_id {
        return Err(unavailable());
    }
    let assessment = required(reader, &key("scientific_assessment", &review.assessment_id))?;
    let a: AssessmentData = parse_stored(&assessment.data)?;
    if assessment.version != 1 || a.assessment_id != review.assessment_id
        || a.investigation_id != registry.investigation_id || a.report.sha256 != review.report_sha256
        || !a.affected_record_ids.iter().any(|id| id == record_id) || review.reasons.is_empty() {
        return Err(corrupt("scientific review assessment differs"));
    }
    let mut sources = BTreeSet::new();
    for reason in &review.reasons {
        if !a.changed_record_ids.contains(&reason.changed_record_id) {
            return Err(corrupt("scientific review change differs from assessment"));
        }
        sources.insert(reason.changed_record_id.as_str());
        sources.insert(reason.via_record_id.as_str());
    }
    // An implicit assessment names the new publication by a deterministic digest.
    // Its change paths can name older records even when the new publication lost access.
    let trigger_record_id = if a.reason.is_none() {
        let trigger = registry.record_ids.iter().find(|id| revision_assessment_id(id) == a.assessment_id)
            .ok_or_else(|| corrupt("scientific review publication trigger missing"))?;
        sources.insert(trigger);
        Some(trigger.clone())
    } else {
        None
    };
    for id in sources {
        check_record(id)?;
    }
    let mut reason_source = None;
    for bound in &a.reason_grants {
        let (row, grant) = science::scientific_grant(reader, &bound.grant_id)?;
        if !grant.active || grant.investigation_id != registry.investigation_id || row.version != bound.version
            || grant.artifact_sha256 != bound.artifact_sha256 {
            return Err(unavailable());
        }
        crate::disclosure::require_disclosable(reader, &bound.artifact_sha256)?;
        if reason_source.is_none() && a.reason.as_ref().is_some_and(|r|
            r.sha256 == bound.artifact_sha256 && r.size_bytes == grant.size_bytes) {
            reason_source = Some(bound.clone());
        }
    }
    if reason_source.is_some() != a.reason.is_some() {
        return Err(corrupt("scientific review reason binding missing"));
    }
    Ok(OpenReview { review, reason_source, trigger_record_id })
}

pub fn decide(
    command: &Envelope,
    reader: &impl StateReader,
    evidence: &Evidence,
) -> Result<Transition, LabError> {
    let captured = snapshot(command, reader)?;
    if captured != evidence.snapshot {
        return Err(conflict("scientific record snapshot changed"));
    }
    let body_size = evidence
        .plan
        .publication
        .as_ref()
        .map(|r| r.document.size_bytes)
        .or_else(|| evidence.plan.reason.as_ref().map(|r| r.size_bytes))
        .or_else(|| {
            evidence
                .plan
                .decision_artifact
                .as_ref()
                .map(|r| r.size_bytes)
        })
        .ok_or_else(|| invalid("record evidence lacks artifact"))?;
    let p = plan(
        command,
        &captured,
        evidence.document.as_ref(),
        evidence.decision.as_ref(),
        body_size,
    )?;
    if p != evidence.plan {
        return Err(conflict("record verification plan differs"));
    }
    let mut writes = BTreeMap::<String, Entity>::new();
    let mut registry = captured.registry.clone();
    let mut states = BTreeMap::<String, (Option<Entity>, ReviewStateData)>::new();
    if let Some(r) = &p.publication {
        let dependencies = native_history_dependencies(&captured, r)?;
        for entity in crate::disclosure::derived_requirements(
            &captured,
            &r.document.sha256,
            r.document.size_bytes,
            &r.grant_bindings,
            &dependencies,
        )? {
            writes.insert(entity.key.clone(), entity);
        }
        let k = key("scientific_record", &r.record_id);
        absent(reader, &k)?;
        writes.insert(k, created("scientific_record", &r.record_id, to_value(r)?));
        registry.record_ids.push(r.record_id.clone());
        registry.record_ids.sort();
        let k = key("scientific_review_state", &r.record_id);
        absent(reader, &k)?;
        states.insert(
            r.record_id.clone(),
            (
                None,
                ReviewStateData {
                    record_id: r.record_id.clone(),
                    open_review_ids: vec![],
                },
            ),
        );
    }
    let mut affected_ids = Vec::new();
    if let Some(assessment_id) = &p.assessment_id {
        let a = evidence
            .assessment
            .as_ref()
            .ok_or_else(|| invalid("shared reassessment proof missing"))?;
        if a.semantics_version != SEMANTICS {
            return Err(invalid("reassessment semantics differs"));
        }
        for reference in [&a.input, &a.report] {
            validate_digest(&reference.sha256)?;
            if reference.size_bytes == 0 || reference.size_bytes > science::MAX_ARTIFACT_BYTES {
                return Err(invalid("reassessment artifact bound"));
            }
        }
        let graph = graph(&captured, &p)?;
        let all: BTreeMap<_, _> = graph.iter().map(|(r, p)| (&r.record_id, *p)).collect();
        let mut seen = BTreeSet::new();
        for item in &a.affected {
            if !seen.insert(item.record_id.clone())
                || all.get(&item.record_id) != Some(&item.prior_needs_reassessment)
                || item.status != "needs_reassessment"
                || item.reasons.is_empty()
                || item.reasons.len() > MAX_CHANGED
            {
                return Err(invalid("verified review attribution differs"));
            }
            for reason in &item.reasons {
                if !p.changed_record_ids.contains(&reason.changed_record_id)
                    || !all.contains_key(&reason.via_record_id)
                {
                    return Err(invalid("review reason source differs"));
                }
            }
            let id = review_id(assessment_id, &item.record_id);
            let k = key("scientific_review", &id);
            absent(reader, &k)?;
            let r = ReviewData {
                review_id: id.clone(),
                investigation_id: captured.investigation_id.clone(),
                record_id: item.record_id.clone(),
                assessment_id: assessment_id.clone(),
                report_sha256: a.report.sha256.clone(),
                reasons: item.reasons.clone(),
                status: ReviewStatus::Open,
                decision: None,
                disposition: None,
                superseding_record_id: None,
                decision_grants: vec![],
            };
            writes.insert(k, created("scientific_review", &id, to_value(r)?));
            if !states.contains_key(&item.record_id) {
                let (e, s) = review_state(reader, &item.record_id)?;
                states.insert(item.record_id.clone(), (Some(e), s));
            }
            let state = &mut states.get_mut(&item.record_id).unwrap().1;
            if state.open_review_ids.len() >= MAX_OPEN_REVIEWS {
                return Err(conflict("open review capacity exhausted"));
            }
            state.open_review_ids.push(id);
            state.open_review_ids.sort();
            affected_ids.push(item.record_id.clone());
        }
        let remaining: BTreeSet<_> = a.unchanged_record_ids.iter().cloned().collect();
        if remaining.len() != a.unchanged_record_ids.len()
            || remaining.intersection(&seen).next().is_some()
            || remaining.union(&seen).cloned().collect::<BTreeSet<_>>()
                != all.keys().map(|s| (*s).clone()).collect()
        {
            return Err(invalid("reassessment graph coverage differs"));
        }
        let k = key("scientific_assessment", assessment_id);
        absent(reader, &k)?;
        let data = AssessmentData {
            assessment_id: assessment_id.clone(),
            investigation_id: captured.investigation_id.clone(),
            registry_version: captured.registry_version,
            changed_record_ids: p.changed_record_ids.clone(),
            input: a.input.clone(),
            report: a.report.clone(),
            semantics_version: a.semantics_version.clone(),
            affected_record_ids: affected_ids.clone(),
            reason: p.reason.clone(),
            reason_grants: p.grants.clone(),
            limitations: LIMITATIONS.iter().map(|s| (*s).into()).collect(),
        };
        writes.insert(
            k,
            created("scientific_assessment", assessment_id, to_value(data)?),
        );
    } else if evidence.assessment.is_some() {
        return Err(invalid("unexpected reassessment proof"));
    }
    if let Some(old) = &p.review {
        let decision_artifact = p
            .decision_artifact
            .as_ref()
            .ok_or_else(|| invalid("review decision artifact absent"))?;
        for entity in crate::disclosure::derived_requirements(
            &captured,
            &decision_artifact.sha256,
            decision_artifact.size_bytes,
            &p.grants,
            &[],
        )? {
            writes.insert(entity.key.clone(), entity);
        }
        let (e, mut r) = review(reader, &old.review_id)?;
        let d = p
            .decision
            .as_ref()
            .ok_or_else(|| invalid("review decision absent"))?;
        r.status = ReviewStatus::Closed;
        r.decision = p.decision_artifact.clone();
        r.disposition = Some(d.disposition);
        r.superseding_record_id = d.superseding_record_id.clone();
        r.decision_grants = p.grants.clone();
        writes.insert(e.key.clone(), changed(e, to_value(r)?)?);
        let (e, mut state) = review_state(reader, &old.record_id)?;
        if !state.open_review_ids.contains(&old.review_id) {
            return Err(corrupt("review not in open index"));
        }
        state.open_review_ids.retain(|v| v != &old.review_id);
        states.insert(old.record_id.clone(), (Some(e), state));
    }
    for (id, (old, data)) in states {
        let entity = if let Some(old) = old {
            changed(old, to_value(data)?)?
        } else {
            created("scientific_review_state", &id, to_value(data)?)
        };
        writes.insert(entity.key.clone(), entity);
    }
    let registry_key = key("scientific_registry", &captured.investigation_id);
    let entity = if let Some(old) = read(reader, &registry_key)? {
        changed(old, to_value(registry)?)?
    } else {
        created(
            "scientific_registry",
            &captured.investigation_id,
            to_value(registry)?,
        )
    };
    writes.insert(registry_key, entity);
    Ok(Transition {
        writes: writes.into_values().collect(),
        outcome: json!({"profile":PROFILE,"record_id":p.publication.as_ref().map(|r|&r.record_id),"assessment_id":p.assessment_id,"affected_record_ids":affected_ids,"closed_review_id":p.review.as_ref().map(|r|&r.review_id),"scientific_validity_established":false,"dispatch_authorized":false}),
    })
}
