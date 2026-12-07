use crate::{codec, Error, Result, SCHEMA_VERSION};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const REASSESSMENT_SEMANTICS_VERSION: &str = "sagrada-lab.dependent-reassessment.v1";
pub const MAX_CLAIM_RECORDS: usize = 4096;

/// How a dependency was recorded, not how true the dependent claim is.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum DependencyKind {
    MechanicallyCaptured,
    Declared,
    Inferred,
    Unknown,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClaimDependency {
    pub record_id: String,
    pub kind: DependencyKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ClaimRecord {
    pub id: String,
    pub content_sha256: String,
    pub dependencies: Vec<ClaimDependency>,
    pub needs_reassessment: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReassessmentRequest {
    pub schema_version: u32,
    pub records: Vec<ClaimRecord>,
    pub changed_record_ids: Vec<String>,
}

/// One shortest path predecessor for each changed root. Resolve its earlier
/// predecessor in this report to reconstruct the path; alternative paths are
/// deliberately not enumerated. The recorded dependency kind is preserved.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReassessmentReason {
    pub changed_record_id: String,
    pub via_record_id: String,
    pub dependency_kind: DependencyKind,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct AffectedClaim {
    pub record_id: String,
    pub prior_needs_reassessment: bool,
    pub status: String,
    pub reasons: Vec<ReassessmentReason>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReassessmentReport {
    pub schema_version: u32,
    pub semantics_version: String,
    pub input_sha256: String,
    pub affected: Vec<AffectedClaim>,
    pub unchanged_record_ids: Vec<String>,
    pub limitations: Vec<String>,
}

fn id(value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > 120
        || !value
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
    {
        Err(Error::Invalid(
            "claim ID must contain 1..120 ASCII letters, digits, underscores or hyphens".into(),
        ))
    } else {
        Ok(())
    }
}
fn validate(request: &ReassessmentRequest) -> Result<()> {
    crate::schema(request.schema_version)?;
    if request.records.len() > MAX_CLAIM_RECORDS || request.changed_record_ids.len() > 64 {
        return Err(Error::Invalid(
            "reassessment input exceeds record/change bounds".into(),
        ));
    }
    let mut ids = BTreeSet::new();
    for record in &request.records {
        id(&record.id)?;
        codec::digest(&record.content_sha256)?;
        if !ids.insert(record.id.as_str()) {
            return Err(Error::Invalid("duplicate claim record".into()));
        }
        if record.dependencies.len() > 64 {
            return Err(Error::Invalid("claim has more than 64 dependencies".into()));
        }
    }
    for record in &request.records {
        let mut deps = BTreeSet::new();
        for dependency in &record.dependencies {
            id(&dependency.record_id)?;
            if dependency.record_id == record.id
                || !ids.contains(dependency.record_id.as_str())
                || !deps.insert(dependency.record_id.as_str())
            {
                return Err(Error::Invalid(
                    "claim dependency is missing, repeated or self-referential".into(),
                ));
            }
        }
    }
    let mut changed = BTreeSet::new();
    for identifier in &request.changed_record_ids {
        id(identifier)?;
        if !ids.contains(identifier.as_str()) || !changed.insert(identifier.as_str()) {
            return Err(Error::Invalid(
                "changed claim is missing or repeated".into(),
            ));
        }
    }
    Ok(())
}

pub fn encode_reassessment_request(request: &ReassessmentRequest) -> Result<Vec<u8>> {
    validate(request)?;
    codec::encode(request)
}
pub fn decode_reassessment_request(bytes: &[u8]) -> Result<ReassessmentRequest> {
    let request = codec::decode(bytes)?;
    validate(&request)?;
    Ok(request)
}
pub fn encode_reassessment_report(report: &ReassessmentReport) -> Result<Vec<u8>> {
    codec::encode(report)
}

/// Mark review obligations without changing the claims, their evidence or any
/// operational records. All dependency kinds remain typed notification paths.
pub fn reassessment(request: &ReassessmentRequest) -> Result<ReassessmentReport> {
    validate(request)?;
    let bytes = encode_reassessment_request(request)?;
    let records: BTreeMap<_, _> = request.records.iter().map(|r| (r.id.as_str(), r)).collect();
    let mut dependents: BTreeMap<&str, Vec<(&str, DependencyKind)>> = BTreeMap::new();
    for record in &request.records {
        for dependency in &record.dependencies {
            dependents
                .entry(&dependency.record_id)
                .or_default()
                .push((&record.id, dependency.kind));
        }
    }
    for edges in dependents.values_mut() {
        edges.sort_unstable();
    }
    let mut affected: BTreeMap<String, AffectedClaim> = BTreeMap::new();
    let changed: BTreeSet<_> = request
        .changed_record_ids
        .iter()
        .map(String::as_str)
        .collect();
    for root in changed {
        let mut visited = BTreeSet::from([root]);
        let mut pending = VecDeque::from([root]);
        while let Some(via) = pending.pop_front() {
            for (dependent, kind) in dependents.get(via).into_iter().flatten() {
                if !visited.insert(*dependent) {
                    continue;
                }
                pending.push_back(*dependent);
                let entry = affected
                    .entry((*dependent).into())
                    .or_insert_with(|| AffectedClaim {
                        record_id: (*dependent).into(),
                        prior_needs_reassessment: records[dependent].needs_reassessment,
                        status: "needs_reassessment".into(),
                        reasons: Vec::new(),
                    });
                entry.reasons.push(ReassessmentReason {
                    changed_record_id: root.into(),
                    via_record_id: via.into(),
                    dependency_kind: *kind,
                });
            }
        }
    }
    let unchanged_record_ids = records
        .keys()
        .filter(|id| !affected.contains_key(**id))
        .map(|id| (*id).into())
        .collect();
    Ok(ReassessmentReport {
        schema_version:SCHEMA_VERSION, semantics_version:REASSESSMENT_SEMANTICS_VERSION.into(),
        input_sha256:codec::sha256(&bytes), affected:affected.into_values().collect(), unchanged_record_ids,
        limitations:vec![
            "Review required is not falsity, retraction or proof that the conclusion changed.".into(),
            "Dependencies describe mechanical capture, declaration, inference or unknown origin; none is promoted to logical entailment.".into(),
            "One deterministic shortest predecessor path per changed root is recorded; alternative paths are not enumerated.".into(),
            "Inputs and operational obligations are unchanged; activation remains a separate daemon command.".into(),
        ],
    })
}
