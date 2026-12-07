//! Pure joins over original, administrator-selected production evidence.
//!
//! This is not an authenticator, filesystem inspector, liability assessment or
//! activation capability. The caller must authenticate the fixed checker and
//! retain every required input verbatim for replay. No legacy bytes are opened
//! as SQLite and no capture, retirement, subprocess or network action occurs.
use lab_core::{
    activation::{ActivationDocument, FenceBinding},
    handoff::{HandoffData, HandoffDocument},
    LabError,
};
use serde::de::{DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeMap;

const META: usize = 2 * 1024 * 1024;
const SMALL: usize = 64 * 1024;
const MAX_ARTIFACTS: u64 = 4096;
const MAX_ARTIFACT: u64 = 128 * 1024 * 1024;
const MAX_TOTAL: u64 = 512 * 1024 * 1024;
const CAPTURE: &str = "legacy_source_capture_v1";
const VERIFY: &str = "legacy_source_verification_v1";
const RETIRE: &str = "legacy_source_retirement_v1";
/// The qualified producer, not the digest of an operator's assertion.
pub(crate) const RETIREMENT_PRODUCER_SHA256: &str =
    "d7d1de862c1297e7e96fa6d14dc9c692cafbce109394b2fc99eae64b1190bcf0";

/// `capture_path` is a fixed relative name under the selected capture root.
/// `None` requires an explicit administrator-enrolled FilePin, except the three
/// existing retirement controls. These are also the complete replay inputs.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RequiredEvidence {
    pub name: &'static str,
    pub capture_path: Option<&'static str>,
    pub maximum_bytes: usize,
}
pub(crate) const REQUIRED_EVIDENCE: &[RequiredEvidence] = &[
    RequiredEvidence {
        name: "retirement_plan",
        capture_path: None,
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "retirement_receipt",
        capture_path: None,
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "retirement_completion",
        capture_path: None,
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "producer_selection",
        capture_path: None,
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "retirement_manifest",
        capture_path: None,
        maximum_bytes: META,
    },
    RequiredEvidence {
        name: "retirement_ack",
        capture_path: None,
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "capture_completion",
        capture_path: None,
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "capture_manifest",
        capture_path: Some("capture.manifest.json"),
        maximum_bytes: META,
    },
    RequiredEvidence {
        name: "capture_ack",
        capture_path: Some("CAPTURED.json"),
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "capture_intent",
        capture_path: Some("capture.intent.json"),
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "export_manifest",
        capture_path: Some("export/manifest.json"),
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "export_intent",
        capture_path: Some("export/export.intent.json"),
        maximum_bytes: SMALL,
    },
    RequiredEvidence {
        name: "source_audit",
        capture_path: Some("export/audit.json"),
        maximum_bytes: META,
    },
];

/// Only identities and counts leave this helper. Artifact bodies, legacy rows,
/// credentials and administrator paths are never included in its output/errors.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct VerifiedProvenance {
    pub source_authority_sha256: String,
    pub source_database_sha256: String,
    pub source_logical_sha256: String,
    pub source_event_head: String,
    pub source_event_count: u64,
    pub artifact_inventory_sha256: String,
    pub registered_artifact_count: u64,
    pub registered_artifact_bytes: u64,
    pub capture_completion_sha256: String,
    pub evidence_sha256: BTreeMap<String, String>,
}
fn invalid() -> LabError {
    LabError::Invalid("production provenance differs or is incomplete".into())
}
fn need(b: bool) -> Result<(), LabError> {
    if b {
        Ok(())
    } else {
        Err(invalid())
    }
}
fn hash(b: &[u8]) -> String {
    sagrada_lab::sha256(b)
}
fn get<'a>(v: &'a Value, k: &str) -> Result<&'a Value, LabError> {
    v.get(k).ok_or_else(invalid)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    get(v, k)?.as_str().ok_or_else(invalid)
}
fn num(v: &Value, k: &str, max: u64) -> Result<u64, LabError> {
    let n = get(v, k)?.as_u64().ok_or_else(invalid)?;
    need(n <= max)?;
    Ok(n)
}
fn pin(v: &Value, k: &str) -> Result<String, LabError> {
    let s = text(v, k)?;
    lab_core::validate_digest(s).map_err(|_| invalid())?;
    Ok(s.into())
}
fn eq(v: &Value, k: &str, x: &Value) -> Result<(), LabError> {
    need(get(v, k)? == x)
}
fn flag(v: &Value, k: &str, b: bool) -> Result<(), LabError> {
    eq(v, k, &json!(b))
}
fn keys(v: &Value, names: &str) -> Result<(), LabError> {
    let m = v.as_object().ok_or_else(invalid)?;
    need(
        m.len() == names.split_whitespace().count()
            && names.split_whitespace().all(|k| m.contains_key(k)),
    )
}
fn profile(v: &Value, p: &str) -> Result<(), LabError> {
    eq(v, "schema_version", &json!(1))?;
    eq(v, "profile", &json!(p))
}
fn identity(v: &Value) -> Result<(), LabError> {
    keys(v, "device inode")?;
    num(v, "device", i64::MAX as u64)?;
    need(num(v, "inode", i64::MAX as u64)? > 0)
}
fn same(a: &Value, ak: &str, b: &Value, bk: &str) -> Result<(), LabError> {
    eq(a, ak, get(b, bk)?)
}
fn flags(v: &Value, yes: &str, no: &str) -> Result<(), LabError> {
    for k in yes.split_whitespace() {
        flag(v, k, true)?;
    }
    for k in no.split_whitespace() {
        flag(v, k, false)?;
    }
    Ok(())
}

// Metadata uses the legacy integer-only subset shared with the Rust codec.
// The audit can contain historical floating timestamps: validate its JSON but
// never reserialize it or hash a reconstructed audit/inventory.
struct Unique {
    depth: usize,
    floats: bool,
}
impl<'de> DeserializeSeed<'de> for Unique {
    type Value = Value;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        if self.depth > 64 {
            return Err(serde::de::Error::custom("depth"));
        }
        d.deserialize_any(self)
    }
}
impl<'de> Visitor<'de> for Unique {
    type Value = Value;
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("bounded unique JSON")
    }
    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }
    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<Value, E> {
        if v > i64::MAX as u64 {
            return Err(E::custom("integer"));
        }
        Ok(v.into())
    }
    fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<Value, E> {
        if !self.floats {
            return Err(E::custom("float"));
        }
        serde_json::Number::from_f64(v)
            .map(Value::Number)
            .ok_or_else(|| E::custom("finite"))
    }
    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(v.into())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = a.next_element_seed(Unique {
            depth: self.depth + 1,
            floats: self.floats,
        })? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }
    fn visit_map<A: MapAccess<'de>>(self, mut a: A) -> Result<Value, A::Error> {
        let mut out = serde_json::Map::new();
        while let Some(k) = a.next_key::<String>()? {
            if out.contains_key(&k) {
                return Err(serde::de::Error::custom("duplicate"));
            }
            let v = a.next_value_seed(Unique {
                depth: self.depth + 1,
                floats: self.floats,
            })?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}
fn decode(raw: &[u8], max: usize, floats: bool, canonical: bool) -> Result<Value, LabError> {
    need(!raw.is_empty() && raw.len() <= max)?;
    let mut d = serde_json::Deserializer::from_slice(raw);
    let v = Unique { depth: 0, floats }
        .deserialize(&mut d)
        .map_err(|_| invalid())?;
    d.end().map_err(|_| invalid())?;
    need(v.is_object())?;
    if canonical {
        need(bytes(&v)? == raw)?;
    }
    Ok(v)
}
fn bytes(v: &Value) -> Result<Vec<u8>, LabError> {
    // serde_json's default map is sorted; no float-bearing object is passed.
    serde_json::to_vec(v).map_err(|_| invalid())
}
fn digest(v: &Value) -> Result<String, LabError> {
    Ok(hash(&bytes(v)?))
}
fn raw_field<'a>(raw: &'a [u8], path: &[&str]) -> Result<&'a [u8], LabError> {
    let mut at = std::str::from_utf8(raw).map_err(|_| invalid())?;
    for k in path {
        let obj: BTreeMap<&str, &RawValue> = serde_json::from_str(at).map_err(|_| invalid())?;
        at = obj.get(k).ok_or_else(invalid)?.get();
    }
    Ok(at.as_bytes())
}
fn metadata(v: &Value, selected: &Value, uid: &Value, gid: &Value) -> Result<(), LabError> {
    keys(v, "dev ino mode uid gid nlink size mtime_ns ctime_ns")?;
    for k in [
        "dev", "ino", "mode", "uid", "gid", "nlink", "size", "mtime_ns", "ctime_ns",
    ] {
        num(v, k, i64::MAX as u64)?;
    }
    same(v, "dev", selected, "device")?;
    same(v, "ino", selected, "inode")?;
    eq(v, "uid", uid)?;
    eq(v, "gid", gid)?;
    eq(v, "nlink", &json!(1))?;
    eq(v, "mode", &json!(0o100600))
}
fn path(v: &Value, k: &str) -> Result<(), LabError> {
    let s = text(v, k)?;
    need(
        s.len() <= 4096
            && s.starts_with('/')
            && s != "/"
            && !s.contains('\0')
            && s.split('/')
                .skip(1)
                .all(|p| !p.is_empty() && p != "." && p != ".."),
    )
}
fn selected_limits(
    cp: &Value,
    v: &Value,
    source: &Value,
    artifacts: &Value,
) -> Result<(), LabError> {
    for limits in [get(cp, "limits")?, get(v, "limits")?] {
        need(
            num(source, "database_bytes", MAX_ARTIFACT)?
                <= num(limits, "max_database_bytes", MAX_ARTIFACT)?,
        )?;
        need(
            num(artifacts, "count", MAX_ARTIFACTS)? <= num(limits, "max_artifacts", MAX_ARTIFACTS)?,
        )?;
        need(
            num(artifacts, "total_bytes", MAX_TOTAL)?
                <= num(limits, "max_total_artifact_bytes", MAX_TOTAL)?,
        )?;
        for item in get(artifacts, "inventory")?
            .as_array()
            .ok_or_else(invalid)?
        {
            need(
                num(item, "size_bytes", MAX_ARTIFACT)?
                    <= num(limits, "max_artifact_bytes", MAX_ARTIFACT)?,
            )?;
        }
    }
    Ok(())
}

pub(crate) fn production_joins(
    controls: &BTreeMap<String, Vec<u8>>,
    doc: &ActivationDocument,
    fence: &FenceBinding,
    opening: &HandoffData,
) -> Result<VerifiedProvenance, LabError> {
    verify(controls, doc, fence, &opening.document, &opening.handoff_id)
}
fn verify(
    controls: &BTreeMap<String, Vec<u8>>,
    doc: &ActivationDocument,
    fence: &FenceBinding,
    opening: &HandoffDocument,
    handoff_id: &str,
) -> Result<VerifiedProvenance, LabError> {
    let mut values = BTreeMap::new();
    let mut hashes = BTreeMap::new();
    for spec in REQUIRED_EVIDENCE {
        let raw = controls.get(spec.name).ok_or_else(invalid)?;
        let audit = spec.name == "source_audit";
        let completion = spec.name == "capture_completion";
        values.insert(
            spec.name,
            decode(raw, spec.maximum_bytes, audit, !audit && !completion)?,
        );
        hashes.insert(spec.name.to_owned(), hash(raw));
    }
    lab_core::handoff::validate_document(opening).map_err(|_| invalid())?;
    need(
        match (doc.schema_version, doc.profile.as_str()) {
            // Preserve the legacy provenance-only contract and its exact bytes.
            (1, "legacy_operational_activation_v1") => true,
            // These profiles reuse the retirement evidence. Each must also
            // satisfy the core validator for its own capability set.
            (3, lab_core::activation::STAGED_TINY_PROFILE) |
            (4, lab_core::activation::COMPOSITE_PROFILE) |
            (5, lab_core::activation::POLICY_COMPOSITE_PROFILE) |
            (6, lab_core::activation::KIMI_SESSION_COMPOSITE_PROFILE) |
            (7, lab_core::activation::OLMO_PROFILE) =>
                lab_core::activation::validate_document(doc).is_ok(),
            _ => false,
        }
            && doc.provenance_profile == "fixed_linux_retirement_v1"
            && doc.handoff_id == handoff_id
            && doc.source_authority_sha256 == opening.source_authority_sha256
            && doc.target_generation == opening.target_generation
            && doc.target_store_identity_sha256 == opening.target_store_identity_sha256
            && doc.target_release_sha256 == opening.target_release_sha256
            && doc.budget_id == opening.budget_id,
    )?;
    need(handoff_id == digest(&serde_json::to_value(opening).map_err(|_| invalid())?)?)?;
    need(
        fence.retirement_plan_sha256 == doc.retirement_plan_sha256
            && fence.target_generation == doc.target_generation
            && fence.target_release_sha256 == doc.target_release_sha256,
    )?;
    for (name, pin) in [
        ("retirement_plan", &doc.retirement_plan_sha256),
        ("retirement_receipt", &doc.retirement_receipt_sha256),
        ("retirement_completion", &doc.retirement_completion_sha256),
        ("capture_manifest", &doc.capture_manifest_sha256),
        ("source_audit", &opening.source_audit_sha256),
    ] {
        need(hashes.get(name) == Some(pin))?;
    }
    let p = &values["retirement_plan"];
    let r = &values["retirement_receipt"];
    keys(p,"schema_version profile verification retirement_id evidence_root wrapper_root expected_boot_id expected_systemctl_sha256 authority_sha256 target_generation target_release_sha256 units timeout_seconds")?;
    profile(p, RETIRE)?;
    pin(p, "expected_systemctl_sha256")?;
    pin(p, "authority_sha256")?;
    eq(p, "target_generation", &json!(doc.target_generation))?;
    eq(
        p,
        "target_release_sha256",
        &json!(doc.target_release_sha256),
    )?;
    eq(p, "expected_boot_id", &json!(fence.boot_id))?;
    need(num(p, "timeout_seconds", 120)? > 0)?;
    eq(
        p,
        "units",
        &json!([
            "research-lab-coordinator.service",
            "research-lab-verifier-broker-1017.service"
        ]),
    )?;
    let v = get(p, "verification")?;
    keys(v,"schema_version profile capture_plan capture_receipt capture_completion_sha256 archive_identity limits")?;
    profile(v, VERIFY)?;
    identity(get(v, "archive_identity")?)?;
    let cp = get(v, "capture_plan")?;
    let cr = get(v, "capture_receipt")?;
    validate_capture_plan(cp)?;
    validate_capture_receipt(cr)?;
    for k in ["evidence_root", "wrapper_root"] {
        path(p, k)?;
    }
    let paths = [
        text(cp, "source_root")?,
        text(cp, "destination")?,
        text(p, "evidence_root")?,
        text(p, "wrapper_root")?,
    ];
    let parent = paths[0].rsplit_once('/').ok_or_else(invalid)?.0;
    need(
        paths
            .iter()
            .all(|s| s.rsplit_once('/').is_some_and(|(p, _)| p == parent))
            && paths
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                == 4,
    )?;
    eq(
        v,
        "capture_completion_sha256",
        &json!(hashes["capture_completion"]),
    )?;
    validate_limits(get(v, "limits")?, true)?;
    let cp_hash = digest(cp)?;
    let v_hash = digest(v)?;
    let capture = &values["capture_manifest"];
    let source = get(capture, "source")?;
    keys(capture,"schema_version profile private capture_id plan_sha256 source export_manifest artifacts checks trust limitations")?;
    profile(capture, CAPTURE)?;
    flag(capture, "private", true)?;
    same(capture, "capture_id", cp, "capture_id")?;
    same(cr, "capture_id", cp, "capture_id")?;
    eq(capture, "plan_sha256", &json!(cp_hash))?;
    eq(cr, "manifest_sha256", &json!(hashes["capture_manifest"]))?;
    eq(cr, "acknowledgement_sha256", &json!(hashes["capture_ack"]))?;
    eq(
        capture,
        "checks",
        &json!({"cooperative_exclusive_lock_held":true,"source_bytes_unchanged_during_capture":true,
        "registered_artifact_contents_verified":true,"original_source_tree_preserved":true}),
    )?;
    eq(
        capture,
        "trust",
        &json!({"source_latest_after_unlock_verified":false,"host_fence_verified":false,
        "source_retired":false,"external_liabilities_complete":false,"relational_state_replayed":false,
        "authority_activated":false,"dispatch_authorized":false,"all_new_effects_blocked":true}),
    )?;
    need(
        values["capture_ack"]
            == json!({"schema_version":1,"profile":CAPTURE,"capture_id":get(cp,"capture_id")?,
        "manifest_sha256":hashes["capture_manifest"],"manifest_bytes":controls["capture_manifest"].len(),
        "publication_status":"candidate_data_ready","outer_terminal_required":true,"retry_authorized":false,"activation_permitted":false}),
    )?;
    need(
        values["capture_intent"]
            == json!({"schema_version":1,"profile":CAPTURE,"capture_id":get(cp,"capture_id")?,
        "plan":cp,"plan_sha256":cp_hash,"retry_authorized":false,"activation_permitted":false}),
    )?;
    keys(source,"directory database lock sidecars database_sha256 database_bytes event_head event_count initial_event_id initial_event_hash logical_database_sha256")?;
    same(source, "directory", cp, "source_identity")?;
    metadata(
        get(source, "database")?,
        get(cp, "database_identity")?,
        get(cp, "source_uid")?,
        get(cp, "source_gid")?,
    )?;
    metadata(
        get(source, "lock")?,
        get(cp, "lock_identity")?,
        get(cp, "source_uid")?,
        get(cp, "source_gid")?,
    )?;
    eq(get(source, "lock")?, "size", &json!(0))?;
    let sidecars = get(source, "sidecars")?;
    keys(
        sidecars,
        "lab.sqlite3-journal lab.sqlite3-wal lab.sqlite3-shm",
    )?;
    eq(sidecars, "lab.sqlite3-journal", &Value::Null)?;
    for (name, max) in [("lab.sqlite3-wal", 0), ("lab.sqlite3-shm", 1024 * 1024)] {
        let m = get(sidecars, name)?;
        if !m.is_null() {
            let id = json!({"device":get(m,"dev")?,"inode":get(m,"ino")?});
            identity(&id)?;
            metadata(m, &id, get(cp, "source_uid")?, get(cp, "source_gid")?)?;
            num(m, "size", max)?;
        }
    }
    same(source, "database_bytes", get(source, "database")?, "size")?;
    need(num(source, "database_bytes", MAX_ARTIFACT)? >= 100)?;
    eq(
        source,
        "database_sha256",
        &json!(opening.source_original_sha256),
    )?;
    eq(
        source,
        "logical_database_sha256",
        &json!(opening.source_logical_sha256),
    )?;
    eq(source, "event_head", &json!(opening.source_head))?;
    eq(source, "event_count", &json!(opening.source_sequence))?;
    pin(source, "initial_event_hash")?;
    let authority = crate::handoff::source_identity(
        text(source, "initial_event_id")?,
        text(source, "initial_event_hash")?,
        text(cp, "storage_schema_sha256")?,
    )
    .map_err(|_| invalid())?;
    need(authority == opening.source_authority_sha256)?;
    for (a, b) in [
        ("source_database_sha256", "database_sha256"),
        ("source_logical_sha256", "logical_database_sha256"),
        ("source_event_head", "event_head"),
        ("source_event_count", "event_count"),
    ] {
        same(cr, a, source, b)?;
    }
    same(cp, "expected_event_head", source, "event_head")?;
    same(cp, "expected_event_count", source, "event_count")?;
    eq(
        cp,
        "storage_schema_sha256",
        &json!(opening.source_schema_sha256),
    )?;
    eq(cp, "codec", &json!(opening.source_codec))?;
    capture_completion(&values["capture_completion"], cp, cr)?;
    export_joins(&values, controls, &hashes, opening, source, cp)?;
    let artifacts = get(capture, "artifacts")?;
    let (inventory_hash, count, total) = inventory(
        artifacts,
        &values["source_audit"],
        &controls["capture_manifest"],
        &controls["source_audit"],
    )?;
    need(inventory_hash == doc.custody_index_sha256)?;
    selected_limits(cp, v, source, artifacts)?;
    let metadata_bound = num(get(v, "limits")?, "max_metadata_bytes", META as u64)? as usize;
    for name in [
        "capture_manifest",
        "capture_ack",
        "capture_intent",
        "export_manifest",
        "export_intent",
        "source_audit",
    ] {
        need(controls[name].len() <= metadata_bound)?;
    }
    eq(cr, "registered_artifact_count", &json!(count))?;
    eq(cr, "registered_artifact_bytes", &json!(total))?;
    retirement_joins(
        p,
        v,
        r,
        &values,
        &hashes,
        fence,
        &v_hash,
        &inventory_hash,
        &authority,
    )?;
    Ok(VerifiedProvenance {
        source_authority_sha256: authority,
        source_database_sha256: opening.source_original_sha256.clone(),
        source_logical_sha256: opening.source_logical_sha256.clone(),
        source_event_head: opening.source_head.clone(),
        source_event_count: opening.source_sequence,
        artifact_inventory_sha256: inventory_hash,
        registered_artifact_count: count,
        registered_artifact_bytes: total,
        capture_completion_sha256: hashes["capture_completion"].clone(),
        evidence_sha256: hashes,
    })
}

fn validate_limits(v: &Value, verification: bool) -> Result<(), LabError> {
    keys(
        v,
        if verification {
            "max_database_bytes max_artifacts max_artifact_bytes max_total_artifact_bytes timeout_seconds max_metadata_bytes"
        } else {
            "max_database_bytes max_artifacts max_artifact_bytes max_total_artifact_bytes timeout_seconds"
        },
    )?;
    for (k, max) in [
        ("max_database_bytes", MAX_ARTIFACT),
        ("max_artifacts", MAX_ARTIFACTS),
        ("max_artifact_bytes", MAX_ARTIFACT),
        ("max_total_artifact_bytes", MAX_TOTAL),
        ("timeout_seconds", 45),
    ] {
        need(num(v, k, max)? > 0)?;
    }
    if verification {
        need(num(v, "max_metadata_bytes", META as u64)? > 0)?;
    }
    Ok(())
}
fn validate_capture_plan(p: &Value) -> Result<(), LabError> {
    keys(p,"capture_id source_root destination source_uid source_gid source_identity database_identity lock_identity expected_event_head expected_event_count schema_version profile storage_schema_sha256 codec limits")?;
    profile(p, CAPTURE)?;
    lab_core::validate_id(text(p, "capture_id")?).map_err(|_| invalid())?;
    for k in ["source_identity", "database_identity", "lock_identity"] {
        identity(get(p, k)?)?;
    }
    need(get(p, "database_identity")? != get(p, "lock_identity")?)?;
    num(p, "source_uid", i32::MAX as u64)?;
    num(p, "source_gid", i32::MAX as u64)?;
    need(
        num(p, "source_uid", i32::MAX as u64)? > 0 && num(p, "expected_event_count", 100_000)? > 0,
    )?;
    path(p, "source_root")?;
    path(p, "destination")?;
    pin(p, "expected_event_head")?;
    eq(
        p,
        "storage_schema_sha256",
        &json!("b06dd1da615e0c70d61eb2cd43e45862c80227779f445533ff2e134196da4365"),
    )?;
    eq(p, "codec", &json!("python_canonical_json_utf8_v1"))?;
    validate_limits(get(p, "limits")?, false)
}
fn validate_capture_receipt(r: &Value) -> Result<(), LabError> {
    keys(r,"capture_id manifest_sha256 acknowledgement_sha256 source_database_sha256 source_logical_sha256 source_event_head source_event_count registered_artifact_count registered_artifact_bytes schema_version profile capture_under_cooperative_lock host_fence_verified source_retired authority_activated dispatch_authorized all_new_effects_blocked")?;
    profile(r, CAPTURE)?;
    for k in [
        "manifest_sha256",
        "acknowledgement_sha256",
        "source_database_sha256",
        "source_logical_sha256",
        "source_event_head",
    ] {
        pin(r, k)?;
    }
    num(r, "source_event_count", 100_000)?;
    num(r, "registered_artifact_count", MAX_ARTIFACTS)?;
    num(r, "registered_artifact_bytes", MAX_TOTAL)?;
    flags(
        r,
        "capture_under_cooperative_lock all_new_effects_blocked",
        "host_fence_verified source_retired authority_activated dispatch_authorized",
    )
}
fn capture_completion(v: &Value, cp: &Value, cr: &Value) -> Result<(), LabError> {
    // Original 2873 outer reconciliation, intentionally NOT the checker terminal
    // or a reconstructed canonical form. Its raw hash is in the retirement plan.
    keys(v,"schema_version recorded_at session_id status remote_exit_code local_outer_exit_code source_and_channels_verified stdout_sha256 caller_sha256 payload_sha256 capture_receipt remote_private_root private_bodies_returned_locally source_bytes_and_registered_artifacts_verified_during_capture source_unchanged_during_capture continuous_source_fence unregistered_or_external_asset_custody_proven funding_or_authority_changed new_provider_or_numerical_job_launched previous_failed_attempt_and_partial_retained automatic_retry next_requirement")?;
    eq(v, "schema_version", &json!(1))?;
    eq(v, "status", &json!("completed_private_capture_verified"))?;
    eq(v, "remote_exit_code", &json!(0))?;
    eq(v, "local_outer_exit_code", &json!(0))?;
    need(num(v, "session_id", i64::MAX as u64)? > 0)?;
    for k in ["stdout_sha256", "caller_sha256", "payload_sha256"] {
        pin(v, k)?;
    }
    eq(v, "capture_receipt", cr)?;
    same(v, "remote_private_root", cp, "destination")?;
    flags(v,"source_and_channels_verified source_bytes_and_registered_artifacts_verified_during_capture source_unchanged_during_capture previous_failed_attempt_and_partial_retained",
        "private_bodies_returned_locally continuous_source_fence unregistered_or_external_asset_custody_proven funding_or_authority_changed new_provider_or_numerical_job_launched automatic_retry")
}
fn export_joins(
    values: &BTreeMap<&str, Value>,
    controls: &BTreeMap<String, Vec<u8>>,
    hashes: &BTreeMap<String, String>,
    opening: &HandoffDocument,
    source: &Value,
    cp: &Value,
) -> Result<(), LabError> {
    let capture = &values["capture_manifest"];
    let e = &values["export_manifest"];
    let a = &values["source_audit"];
    eq(
        capture,
        "export_manifest",
        &json!({"filename":"export/manifest.json","sha256":hashes["export_manifest"],"size_bytes":controls["export_manifest"].len()}),
    )?;
    profile(e, "legacy_snapshot_export_v1")?;
    flag(e, "private", true)?;
    for (key, filename, pin) in [
        (
            "source",
            "original.sqlite3",
            &opening.source_original_sha256,
        ),
        (
            "derivative",
            "logical.sqlite3",
            &opening.source_export_sha256,
        ),
        ("audit", "audit.json", &opening.source_audit_sha256),
        ("intent", "export.intent.json", &hashes["export_intent"]),
    ] {
        let r = get(e, key)?;
        eq(r, "filename", &json!(filename))?;
        eq(r, "sha256", &json!(pin))?;
        need(num(r, "size_bytes", MAX_ARTIFACT)? > 0)?;
    }
    same(get(e, "source")?, "size_bytes", source, "database_bytes")?;
    eq(get(e, "derivative")?, "journal_mode", &json!("delete"))?;
    eq(
        get(e, "audit")?,
        "size_bytes",
        &json!(controls["source_audit"].len()),
    )?;
    eq(
        get(e, "intent")?,
        "size_bytes",
        &json!(controls["export_intent"].len()),
    )?;
    same(
        e,
        "source_storage_schema_sha256",
        cp,
        "storage_schema_sha256",
    )?;
    same(e, "source_codec", cp, "codec")?;
    for (x, y) in [
        ("logical_database_sha256", "logical_database_sha256"),
        ("source_event_head", "event_head"),
        ("source_event_count", "event_count"),
        ("source_initial_event_id", "initial_event_id"),
        ("source_initial_event_hash", "initial_event_hash"),
    ] {
        same(e, x, source, y)?;
    }
    need(
        values["export_intent"]
            == json!({"schema_version":1,"profile":"legacy_snapshot_export_v1",
        "source_sha256":opening.source_original_sha256,"source_bytes":get(source,"database_bytes")?,
        "source_storage_schema_sha256":opening.source_schema_sha256,"source_codec":opening.source_codec,
        "source_latest_state_verified":false,"authority_activated":false}),
    )?;
    profile(a, "legacy_authority_snapshot_audit_v1")?;
    flag(a, "private", true)?;
    same(a, "database_sha256", get(e, "derivative")?, "sha256")?;
    same(a, "database_bytes", get(e, "derivative")?, "size_bytes")?;
    same(
        a,
        "logical_database_sha256",
        source,
        "logical_database_sha256",
    )?;
    let s = get(a, "source")?;
    eq(s, "schema_version", &json!(1))?;
    same(s, "storage_schema_sha256", cp, "storage_schema_sha256")?;
    same(s, "codec", cp, "codec")?;
    same(s, "event_head", source, "event_head")?;
    same(s, "event_count", source, "event_count")
}
fn inventory(
    artifacts: &Value,
    audit: &Value,
    capture_raw: &[u8],
    audit_raw: &[u8],
) -> Result<(String, u64, u64), LabError> {
    keys(
        artifacts,
        "inventory inventory_sha256 count total_bytes contents_verified",
    )?;
    flag(artifacts, "contents_verified", true)?;
    let raw = raw_field(capture_raw, &["artifacts", "inventory"])?;
    let other = raw_field(audit_raw, &["artifacts", "inventory"])?;
    need(raw == other)?;
    let sha = hash(raw);
    eq(artifacts, "inventory_sha256", &json!(sha))?;
    let inventory = get(artifacts, "inventory")?
        .as_array()
        .ok_or_else(invalid)?;
    need(inventory.len() <= MAX_ARTIFACTS as usize)?;
    let mut previous = String::new();
    let mut total = 0u64;
    for item in inventory {
        keys(item, "sha256 size_bytes media_type visibility purpose")?;
        let current = pin(item, "sha256")?;
        need(previous < current)?;
        previous = current;
        total = total
            .checked_add(num(item, "size_bytes", MAX_ARTIFACT)?)
            .ok_or_else(invalid)?;
        need(total <= MAX_TOTAL)?;
        for k in ["media_type", "visibility", "purpose"] {
            need(!text(item, k)?.is_empty())?;
        }
    }
    let count = inventory.len() as u64;
    eq(artifacts, "count", &json!(count))?;
    eq(artifacts, "total_bytes", &json!(total))?;
    let a = get(audit, "artifacts")?;
    eq(a, "count", &json!(count))?;
    eq(a, "inventory_sha256", &json!(sha))?;
    Ok((sha, count, total))
}

fn retirement_joins(
    p: &Value,
    v: &Value,
    r: &Value,
    values: &BTreeMap<&str, Value>,
    hashes: &BTreeMap<String, String>,
    fence: &FenceBinding,
    v_hash: &str,
    inventory_hash: &str,
    source_authority_sha256: &str,
) -> Result<(), LabError> {
    keys(r,"retirement_id plan_sha256 manifest_sha256 acknowledgement_sha256 source_verification_plan_sha256 capture_manifest_sha256 capture_acknowledgement_sha256 capture_completion_sha256 source_database_sha256 source_logical_sha256 source_event_head source_event_count artifact_inventory_sha256 registered_artifact_count registered_artifact_bytes source_identity wrapper_identity refusal_sha256 boot_id target_generation target_release_sha256 authority_sha256 admission_controls_sha256 final_access_observation_sha256 fence_fingerprint schema_version profile source_retired selected_admission_closed root_private_path_exclusion external_custody_complete authority_activated dispatch_authorized automatic_retry")?;
    profile(r, RETIRE)?;
    for (k, val) in r.as_object().ok_or_else(invalid)? {
        if k.ends_with("sha256") || k == "fence_fingerprint" {
            lab_core::validate_digest(val.as_str().ok_or_else(invalid)?).map_err(|_| invalid())?;
        }
    }
    flags(
        r,
        "source_retired selected_admission_closed root_private_path_exclusion",
        "external_custody_complete authority_activated dispatch_authorized automatic_retry",
    )?;
    let cp = get(v, "capture_plan")?;
    let cr = get(v, "capture_receipt")?;
    same(r, "retirement_id", p, "retirement_id")?;
    eq(r, "plan_sha256", &json!(hashes["retirement_plan"]))?;
    eq(r, "source_verification_plan_sha256", &json!(v_hash))?;
    for k in [
        "source_database_sha256",
        "source_logical_sha256",
        "source_event_head",
        "source_event_count",
        "registered_artifact_count",
        "registered_artifact_bytes",
    ] {
        same(r, k, cr, k)?;
    }
    eq(
        r,
        "capture_manifest_sha256",
        &json!(hashes["capture_manifest"]),
    )?;
    eq(
        r,
        "capture_acknowledgement_sha256",
        &json!(hashes["capture_ack"]),
    )?;
    eq(
        r,
        "capture_completion_sha256",
        &json!(hashes["capture_completion"]),
    )?;
    eq(r, "artifact_inventory_sha256", &json!(inventory_hash))?;
    same(r, "source_identity", cp, "source_identity")?;
    identity(get(r, "wrapper_identity")?)?;
    same(
        get(r, "wrapper_identity")?,
        "device",
        get(r, "source_identity")?,
        "device",
    )?;
    need(get(r, "wrapper_identity")? != get(r, "source_identity")?)?;
    same(r, "boot_id", p, "expected_boot_id")?;
    for k in [
        "target_generation",
        "target_release_sha256",
        "authority_sha256",
    ] {
        same(r, k, p, k)?;
    }
    eq(
        r,
        "fence_fingerprint",
        &json!(fence.source_fence_fingerprint_sha256),
    )?;
    let refusal = json!({"schema_version":1,"profile":"legacy_source_path_refusal_v1","retirement_id":get(p,"retirement_id")?,
        "plan_sha256":hashes["retirement_plan"],"source_identity":get(r,"source_identity")?,
        "capture_manifest_sha256":hashes["capture_manifest"],"legacy_initialization_allowed":false,"legacy_dispatch_allowed":false,"automatic_retry":false});
    eq(r, "refusal_sha256", &json!(digest(&refusal)?))?;
    let m = &values["retirement_manifest"];
    keys(m,"schema_version profile private retirement_id plan_sha256 source_verification source_identity wrapper_identity refusal_sha256 boot_id target_generation target_release_sha256 authority_sha256 admission_controls final_access fence_fingerprint whole_original_tree_preserved source_retired root_private_path_exclusion selected_admission_closed external_custody_complete authority_activated dispatch_authorized all_imported_obligations_preserved automatic_retry outer_terminal_required exclusive_administrator_assumption")?;
    profile(m, RETIRE)?;
    flags(m,"private whole_original_tree_preserved source_retired root_private_path_exclusion selected_admission_closed all_imported_obligations_preserved outer_terminal_required exclusive_administrator_assumption",
        "external_custody_complete authority_activated dispatch_authorized automatic_retry")?;
    for k in [
        "retirement_id",
        "plan_sha256",
        "source_identity",
        "wrapper_identity",
        "refusal_sha256",
        "boot_id",
        "target_generation",
        "target_release_sha256",
        "authority_sha256",
        "fence_fingerprint",
    ] {
        same(m, k, r, k)?;
    }
    eq(r, "manifest_sha256", &json!(hashes["retirement_manifest"]))?;
    eq(
        r,
        "admission_controls_sha256",
        &json!(digest(get(m, "admission_controls")?)?),
    )?;
    eq(
        r,
        "final_access_observation_sha256",
        &json!(digest(get(m, "final_access")?)?),
    )?;
    let f = get(m, "source_verification")?;
    let expected = json!({"schema_version":1,"profile":VERIFY,"plan_sha256":v_hash,"capture_id":get(cp,"capture_id")?,
        "capture_completion_sha256":hashes["capture_completion"],"capture_manifest_sha256":hashes["capture_manifest"],
        "capture_acknowledgement_sha256":hashes["capture_ack"],"source_database_sha256":get(cr,"source_database_sha256")?,
        "source_logical_sha256":get(cr,"source_logical_sha256")?,"source_event_head":get(cr,"source_event_head")?,
        "source_event_count":get(cr,"source_event_count")?,"artifact_inventory_sha256":inventory_hash,
        "registered_artifact_count":get(cr,"registered_artifact_count")?,"registered_artifact_bytes":get(cr,"registered_artifact_bytes")?});
    need(f == &expected)?;
    let fingerprint = json!({"schema_version":1,"profile":"legacy_source_fence_fingerprint_v1","plan_sha256":hashes["retirement_plan"],
        "boot_id":get(p,"expected_boot_id")?,"source_identity":get(r,"source_identity")?,"wrapper_identity":get(r,"wrapper_identity")?,
        "refusal_sha256":get(r,"refusal_sha256")?,"admission_controls_sha256":get(r,"admission_controls_sha256")?,
        "target_generation":get(p,"target_generation")?,"target_release_sha256":get(p,"target_release_sha256")?,"authority_sha256":get(p,"authority_sha256")?});
    eq(r, "fence_fingerprint", &json!(digest(&fingerprint)?))?;
    need(
        values["retirement_ack"]
            == json!({"schema_version":1,"profile":RETIRE,"retirement_id":get(p,"retirement_id")?,
        "manifest_sha256":hashes["retirement_manifest"],"plan_sha256":hashes["retirement_plan"],"publication_status":"candidate_retirement_complete",
        "outer_terminal_required":true,"activation_authorized":false,"automatic_retry":false}),
    )?;
    eq(
        r,
        "acknowledgement_sha256",
        &json!(hashes["retirement_ack"]),
    )?;
    producer_joins(p, values, hashes, source_authority_sha256)
}
fn producer_joins(
    p: &Value,
    values: &BTreeMap<&str, Value>,
    hashes: &BTreeMap<String, String>,
    source_authority_sha256: &str,
) -> Result<(), LabError> {
    let s = &values["producer_selection"];
    let operation = text(s, "operation_id")?;
    lab_core::validate_id(operation).map_err(|_| invalid())?;
    need(
        s == &json!({"schema_version":1,"profile":"legacy_source_retirement_selection_v1","operation_id":operation,
        "producer_sha256":RETIREMENT_PRODUCER_SHA256,"retirement_plan_sha256":hashes["retirement_plan"],
        // The source identity is derived from the opening's initial event/schema.
        // The plan/receipt authority_sha256 is a separate permission reference.
        "source_authority_sha256":source_authority_sha256,"target_generation":get(p,"target_generation")?,
        "target_release_sha256":get(p,"target_release_sha256")?}),
    )?;
    need(
        values["retirement_completion"]
            == json!({"schema_version":1,"profile":"legacy_source_retirement_outer_terminal_v1",
        "operation_id":operation,"selection_sha256":hashes["producer_selection"],"producer_sha256":RETIREMENT_PRODUCER_SHA256,
        "retirement_plan_sha256":hashes["retirement_plan"],"retirement_receipt_sha256":hashes["retirement_receipt"],
        "terminal":"completed","exit_code":0,"stdin_fully_written":true,"output_drained":true,"successful_receipt_returned":true}),
    )
}

#[cfg(test)]
pub(crate) const GENERATED_ARTIFACT: &[u8] = b"original-artifact";

#[cfg(test)]
#[path = "activation_provenance_original_tests.rs"]
mod original_tests;

/// Synthetic original records for composed in-process replay tests only.
#[cfg(test)]
pub(crate) fn generated_fixture() -> (
    BTreeMap<String, Vec<u8>>,
    ActivationDocument,
    FenceBinding,
    HandoffDocument,
    String,
) {
    tests::synthetic()
}

/// Test-only generated provenance inputs bound before any DAG serialization.
#[cfg(test)]
pub(crate) struct GeneratedSource<'a> {
 pub opening:&'a HandoffDocument,
 pub audit:&'a [u8],
 pub manifest:&'a [u8],
 pub database_bytes:u64,
 pub initial_event_id:&'a str,
 pub initial_event_hash:&'a str,
 pub boot_id:&'a str,
}
#[cfg(test)]
pub(crate) fn generated_fixture_for_source(source:GeneratedSource<'_>)->(BTreeMap<String,Vec<u8>>,ActivationDocument,FenceBinding,HandoffDocument,String){let out=tests::synthetic_from(Some(source));verify(&out.0,&out.1,&out.2,&out.3,&out.4).expect("generated seeded provenance must pass unchanged verifier");out}

#[cfg(test)]
mod tests {
    use super::*;
    // Entirely generated records, never copies represented as actual host
    // evidence. Production must supply the selected original bytes separately.
    pub(super) fn synthetic() -> (
        BTreeMap<String, Vec<u8>>,
        ActivationDocument,
        FenceBinding,
        HandoffDocument,
        String,
    ) {
        synthetic_from(None)
    }
    pub(super) fn synthetic_from(seed:Option<GeneratedSource<'_>>) -> (BTreeMap<String,Vec<u8>>,ActivationDocument,FenceBinding,HandoffDocument,String) {
        let h = |c:char| match seed.as_ref() {Some(s)=>match c {'a'=>s.opening.source_head.clone(),'b'=>s.opening.source_original_sha256.clone(),'f'=>s.opening.source_export_sha256.clone(),'d'=>s.opening.source_logical_sha256.clone(),'6'=>s.opening.target_release_sha256.clone(),'8'=>s.opening.target_store_identity_sha256.clone(),'7'=>s.opening.verifier_sha256.clone(),_=>c.to_string().repeat(64)},None=>c.to_string().repeat(64)};
        let source_count=seed.as_ref().map_or(5,|s|s.opening.source_sequence);
        let source_bytes=seed.as_ref().map_or(4096,|s|s.database_bytes);
        let source_schema=seed.as_ref().map_or("b06dd1da615e0c70d61eb2cd43e45862c80227779f445533ff2e134196da4365",|s|s.opening.source_schema_sha256.as_str());
        let source_codec=seed.as_ref().map_or("python_canonical_json_utf8_v1",|s|s.opening.source_codec.as_str());
        let generation=seed.as_ref().map_or("synthetic-generation",|s|s.opening.target_generation.as_str());
        let boot=seed.as_ref().map_or("01234567-89ab-cdef-0123-456789abcdef",|s|s.boot_id);
        // Real retained identity roles, within an otherwise synthetic record
        // chain. They must never be equated with each other.
        let initial_id = seed.as_ref().map_or("event_a3705bce78134ac5b7a1b2f248e572ad",|s|s.initial_event_id);
        let initial_hash = seed.as_ref().map_or("d4352af9be561bbb55e6b79b8968832949ea63a15c0544c1aeed304a16a1fb8b",|s|s.initial_event_hash);
        let permission = "90dc3a1baf614f4c348d528a51fb9d3d0c9d5c51a2b64b64308c3be368d00200";
        let mut c = BTreeMap::<String, Vec<u8>>::new();
        fn put(c: &mut BTreeMap<String, Vec<u8>>, name: &str, v: &Value) -> String {
            let raw = bytes(v).unwrap();
            let sha = hash(&raw);
            c.insert(name.into(), raw);
            sha
        }
        let limits = json!({"max_database_bytes":MAX_ARTIFACT,"max_artifacts":MAX_ARTIFACTS,
            "max_artifact_bytes":MAX_ARTIFACT,"max_total_artifact_bytes":MAX_TOTAL,"timeout_seconds":45});
        let cp = json!({"schema_version":1,"profile":CAPTURE,"capture_id":"synthetic-capture",
            "source_root":"/private/source","destination":"/private/capture","source_uid":10001,"source_gid":10001,
            "source_identity":{"device":1,"inode":2},"database_identity":{"device":1,"inode":3},"lock_identity":{"device":1,"inode":4},
            "expected_event_head":h('a'),"expected_event_count":source_count,
            "storage_schema_sha256":source_schema,
            "codec":source_codec,"limits":limits});
        let db = json!({"dev":1,"ino":3,"mode":0o100600,"uid":10001,"gid":10001,"nlink":1,"size":source_bytes,"mtime_ns":20,"ctime_ns":21});
        let mut lock = db.clone();
        lock["ino"] = json!(4);
        lock["size"] = json!(0);
        let source = json!({"directory":cp["source_identity"],"database":db,"lock":lock,
            "sidecars":{"lab.sqlite3-journal":null,"lab.sqlite3-wal":null,"lab.sqlite3-shm":null},
            "database_sha256":h('b'),"database_bytes":source_bytes,"event_head":h('a'),"event_count":source_count,
            "initial_event_id":initial_id,"initial_event_hash":initial_hash,"logical_database_sha256":h('d')});
        let default_rows = json!([artifact(
            &hash(GENERATED_ARTIFACT),
            GENERATED_ARTIFACT.len() as u64
        )]);
        let supplied_audit=seed.as_ref().map(|s|serde_json::from_slice::<Value>(s.audit).unwrap());
        let rows=supplied_audit.as_ref().map_or(default_rows,|a|a["artifacts"]["inventory"].clone());
        let artifact_count=rows.as_array().unwrap().len() as u64;
        let artifact_bytes=if seed.is_some(){rows.as_array().unwrap().iter().map(|r|r["bytes"].as_u64().unwrap_or(0)).sum::<u64>()}else{17};
        let inv_sha = digest(&rows).unwrap();
        let artifacts = json!({"inventory":rows,"inventory_sha256":inv_sha,"count":artifact_count,"total_bytes":artifact_bytes,"contents_verified":true});
        let mut audit = json!({"schema_version":1,"profile":"legacy_authority_snapshot_audit_v1","private":true,
            "database_sha256":h('f'),"database_bytes":source_bytes,"logical_database_sha256":h('d'),
            "source":{"schema_version":1,"storage_schema_sha256":cp["storage_schema_sha256"],"codec":cp["codec"],"event_head":h('a'),"event_count":source_count},
            "artifacts":{"inventory":rows,"inventory_sha256":inv_sha,"count":artifact_count},"historical_timestamp":1.25});
        if let Some(s)=&seed {let mut supplied:Value=serde_json::from_slice(s.audit).unwrap();for key in ["inventory","inventory_sha256","count"]{supplied["artifacts"][key]=audit["artifacts"][key].clone();}audit=supplied;}
        let audit_sha = put(&mut c, "source_audit", &audit);
        let export_intent = json!({"schema_version":1,"profile":"legacy_snapshot_export_v1","source_sha256":h('b'),"source_bytes":source_bytes,
            "source_storage_schema_sha256":cp["storage_schema_sha256"],"source_codec":cp["codec"],"source_latest_state_verified":false,"authority_activated":false});
        let ei_sha = put(&mut c, "export_intent", &export_intent);
        let mut export = json!({"schema_version":1,"profile":"legacy_snapshot_export_v1","private":true,
            "source":{"filename":"original.sqlite3","sha256":h('b'),"size_bytes":source_bytes,"journal_header":"0202"},
            "derivative":{"filename":"logical.sqlite3","sha256":h('f'),"size_bytes":source_bytes,"journal_mode":"delete"},
            "audit":{"filename":"audit.json","sha256":audit_sha,"size_bytes":c["source_audit"].len()},
            "intent":{"filename":"export.intent.json","sha256":ei_sha,"size_bytes":c["export_intent"].len()},
            "source_storage_schema_sha256":cp["storage_schema_sha256"],"source_codec":cp["codec"],"logical_database_sha256":h('d'),
            "source_event_head":h('a'),"source_event_count":source_count,"source_initial_event_id":source["initial_event_id"],"source_initial_event_hash":initial_hash});
        if let Some(s)=&seed {let supplied:Value=serde_json::from_slice(s.manifest).unwrap();for key in ["sqlite_version","checks","trust","limitations"]{export[key]=supplied[key].clone();}export["source"]["journal_header"]=supplied["source"]["journal_header"].clone();}
        let export_sha = put(&mut c, "export_manifest", &export);
        let capture = json!({"schema_version":1,"profile":CAPTURE,"private":true,"capture_id":cp["capture_id"],"plan_sha256":digest(&cp).unwrap(),
            "source":source,"export_manifest":{"filename":"export/manifest.json","sha256":export_sha,"size_bytes":c["export_manifest"].len()},
            "artifacts":artifacts,"checks":{"cooperative_exclusive_lock_held":true,"source_bytes_unchanged_during_capture":true,
                "registered_artifact_contents_verified":true,"original_source_tree_preserved":true},
            "trust":{"source_latest_after_unlock_verified":false,"host_fence_verified":false,"source_retired":false,"external_liabilities_complete":false,
                "relational_state_replayed":false,"authority_activated":false,"dispatch_authorized":false,"all_new_effects_blocked":true},"limitations":[]});
        let capture_sha = put(&mut c, "capture_manifest", &capture);
        let ca = json!({"schema_version":1,"profile":CAPTURE,"capture_id":cp["capture_id"],"manifest_sha256":capture_sha,
            "manifest_bytes":c["capture_manifest"].len(),"publication_status":"candidate_data_ready","outer_terminal_required":true,"retry_authorized":false,"activation_permitted":false});
        let ca_sha = put(&mut c, "capture_ack", &ca);
        put(
            &mut c,
            "capture_intent",
            &json!({"schema_version":1,"profile":CAPTURE,"capture_id":cp["capture_id"],"plan":cp,
            "plan_sha256":digest(&cp).unwrap(),"retry_authorized":false,"activation_permitted":false}),
        );
        let cr = json!({"schema_version":1,"profile":CAPTURE,"capture_id":cp["capture_id"],"manifest_sha256":capture_sha,"acknowledgement_sha256":ca_sha,
            "source_database_sha256":h('b'),"source_logical_sha256":h('d'),"source_event_head":h('a'),"source_event_count":source_count,
            "registered_artifact_count":artifact_count,"registered_artifact_bytes":artifact_bytes,"capture_under_cooperative_lock":true,"all_new_effects_blocked":true,
            "host_fence_verified":false,"source_retired":false,"authority_activated":false,"dispatch_authorized":false});
        let cc = json!({"schema_version":1,"recorded_at":"synthetic","session_id":1,"status":"completed_private_capture_verified",
            "remote_exit_code":0,"local_outer_exit_code":0,"source_and_channels_verified":true,"stdout_sha256":h('1'),"caller_sha256":h('2'),"payload_sha256":h('3'),
            "capture_receipt":cr,"remote_private_root":cp["destination"],"private_bodies_returned_locally":false,
            "source_bytes_and_registered_artifacts_verified_during_capture":true,"source_unchanged_during_capture":true,"continuous_source_fence":false,
            "unregistered_or_external_asset_custody_proven":false,"funding_or_authority_changed":false,"new_provider_or_numerical_job_launched":false,
            "previous_failed_attempt_and_partial_retained":true,"automatic_retry":false,"next_requirement":"synthetic only"});
        // Original reconciliation bytes need not be canonical. Preserve them.
        let cc_raw = serde_json::to_vec_pretty(&cc).unwrap();
        let cc_sha = hash(&cc_raw);
        c.insert("capture_completion".into(), cc_raw);
        let mut vl = limits.clone();
        vl["max_metadata_bytes"] = json!(META);
        let v = json!({"schema_version":1,"profile":VERIFY,"capture_plan":cp,"capture_receipt":cr,
            "capture_completion_sha256":cc_sha,"archive_identity":{"device":1,"inode":8},"limits":vl});
        let v_hash = digest(&v).unwrap();
        let p = json!({"schema_version":1,"profile":RETIRE,"verification":v,"retirement_id":"synthetic-retirement",
            "evidence_root":"/private/retirement","wrapper_root":"/private/wrapper","expected_boot_id":boot,
            "expected_systemctl_sha256":h('4'),"authority_sha256":permission,"target_generation":generation,"target_release_sha256":h('6'),
            "units":["research-lab-coordinator.service","research-lab-verifier-broker-1017.service"],"timeout_seconds":120});
        let p_hash = put(&mut c, "retirement_plan", &p);
        let wrapper = json!({"device":1,"inode":9});
        let refusal = json!({"schema_version":1,"profile":"legacy_source_path_refusal_v1","retirement_id":p["retirement_id"],"plan_sha256":p_hash,
            "source_identity":cp["source_identity"],"capture_manifest_sha256":capture_sha,
            "legacy_initialization_allowed":false,"legacy_dispatch_allowed":false,"automatic_retry":false});
        let refusal_sha = digest(&refusal).unwrap();
        let admission=json!(["research-lab-coordinator.service","research-lab-verifier-broker-1017.service"].iter().enumerate().map(|(i,unit)| {
            json!({"unit":unit,"mask_identity":{"dev":1,"ino":30+i,"mode":0o120777,"uid":0,"gid":0,"nlink":1,"size":9,"mtime_ns":20,"ctime_ns":21},
                "state":{"Id":unit,"Names":unit,"LoadState":"masked","ActiveState":"inactive","SubState":"dead","MainPID":"0","ControlPID":"0",
                    "ControlGroup":"","UnitFileState":"masked","FragmentPath":"/dev/null","DropInPaths":"","Job":"","NeedDaemonReload":"no","Triggers":"","TriggeredBy":""}})
        }).collect::<Vec<_>>());
        let access = json!({"schema_version":1,"profile":"legacy_no_live_access_v1","boot_id":p["expected_boot_id"],
            "processes":[{"pid":1,"start_ticks":20,"tasks":1}],"tasks":1,"descriptors":2,"observer_pid":2,"all_observed_tasks_checked":true,
            "legacy_uid_present":false,"known_source_access_present":false,"exclusive_administrator_assumption":true,"universal_hostile_root_exclusion":false});
        let fence_sha=digest(&json!({"schema_version":1,"profile":"legacy_source_fence_fingerprint_v1","plan_sha256":p_hash,
            "boot_id":p["expected_boot_id"],"source_identity":cp["source_identity"],"wrapper_identity":wrapper,"refusal_sha256":refusal_sha,
            "admission_controls_sha256":digest(&admission).unwrap(),"target_generation":p["target_generation"],"target_release_sha256":p["target_release_sha256"],"authority_sha256":p["authority_sha256"]})).unwrap();
        let facts = json!({"schema_version":1,"profile":VERIFY,"plan_sha256":v_hash,"capture_id":cp["capture_id"],"capture_completion_sha256":cc_sha,
            "capture_manifest_sha256":capture_sha,"capture_acknowledgement_sha256":ca_sha,"source_database_sha256":h('b'),"source_logical_sha256":h('d'),
            "source_event_head":h('a'),"source_event_count":source_count,"artifact_inventory_sha256":inv_sha,"registered_artifact_count":artifact_count,"registered_artifact_bytes":artifact_bytes});
        let m = json!({"schema_version":1,"profile":RETIRE,"private":true,"retirement_id":p["retirement_id"],"plan_sha256":p_hash,"source_verification":facts,
            "source_identity":cp["source_identity"],"wrapper_identity":wrapper,"refusal_sha256":refusal_sha,"boot_id":p["expected_boot_id"],
            "target_generation":p["target_generation"],"target_release_sha256":p["target_release_sha256"],"authority_sha256":p["authority_sha256"],
            "admission_controls":admission,"final_access":access,"fence_fingerprint":fence_sha,"whole_original_tree_preserved":true,"source_retired":true,
            "root_private_path_exclusion":true,"selected_admission_closed":true,"external_custody_complete":false,"authority_activated":false,"dispatch_authorized":false,
            "all_imported_obligations_preserved":true,"automatic_retry":false,"outer_terminal_required":true,"exclusive_administrator_assumption":true});
        let m_sha = put(&mut c, "retirement_manifest", &m);
        let ack = json!({"schema_version":1,"profile":RETIRE,"retirement_id":p["retirement_id"],"manifest_sha256":m_sha,"plan_sha256":p_hash,
            "publication_status":"candidate_retirement_complete","outer_terminal_required":true,"activation_authorized":false,"automatic_retry":false});
        let ack_sha = put(&mut c, "retirement_ack", &ack);
        let r = json!({"schema_version":1,"profile":RETIRE,"retirement_id":p["retirement_id"],"plan_sha256":p_hash,"manifest_sha256":m_sha,"acknowledgement_sha256":ack_sha,
            "source_verification_plan_sha256":v_hash,"capture_manifest_sha256":capture_sha,"capture_acknowledgement_sha256":ca_sha,"capture_completion_sha256":cc_sha,
            "source_database_sha256":h('b'),"source_logical_sha256":h('d'),"source_event_head":h('a'),"source_event_count":source_count,"artifact_inventory_sha256":inv_sha,
            "registered_artifact_count":artifact_count,"registered_artifact_bytes":artifact_bytes,"source_identity":cp["source_identity"],"wrapper_identity":wrapper,"refusal_sha256":refusal_sha,
            "boot_id":p["expected_boot_id"],"target_generation":p["target_generation"],"target_release_sha256":p["target_release_sha256"],"authority_sha256":p["authority_sha256"],
            "admission_controls_sha256":digest(&admission).unwrap(),"final_access_observation_sha256":digest(&access).unwrap(),"fence_fingerprint":fence_sha,
            "source_retired":true,"selected_admission_closed":true,"root_private_path_exclusion":true,"external_custody_complete":false,
            "authority_activated":false,"dispatch_authorized":false,"automatic_retry":false});
        let r_sha = put(&mut c, "retirement_receipt", &r);
        let authority = crate::handoff::source_identity(
            initial_id,
            initial_hash,
            cp["storage_schema_sha256"].as_str().unwrap(),
        )
        .unwrap();
        let selection = json!({"schema_version":1,"profile":"legacy_source_retirement_selection_v1","operation_id":"synthetic-only",
            "producer_sha256":RETIREMENT_PRODUCER_SHA256,"retirement_plan_sha256":p_hash,"source_authority_sha256":authority,
            "target_generation":p["target_generation"],"target_release_sha256":p["target_release_sha256"]});
        let s_sha = put(&mut c, "producer_selection", &selection);
        let t = json!({"schema_version":1,"profile":"legacy_source_retirement_outer_terminal_v1","operation_id":"synthetic-only",
            "selection_sha256":s_sha,"producer_sha256":RETIREMENT_PRODUCER_SHA256,"retirement_plan_sha256":p_hash,"retirement_receipt_sha256":r_sha,
            "terminal":"completed","exit_code":0,"stdin_fully_written":true,"output_drained":true,"successful_receipt_returned":true});
        let t_sha = put(&mut c, "retirement_completion", &t);
        let mut opening:HandoffDocument=serde_json::from_value(json!({"schema_version":1,"profile":"legacy_bookkeeping_opening_v1",
            "source_authority_sha256":authority,"source_original_sha256":h('b'),"source_export_sha256":h('f'),"source_audit_sha256":audit_sha,
            "source_logical_sha256":h('d'),"source_schema_sha256":cp["storage_schema_sha256"],"source_codec":cp["codec"],"source_head":h('a'),"source_sequence":source_count,
            "verifier_sha256":h('7'),"target_generation":p["target_generation"],"target_store_identity_sha256":h('8'),"target_release_sha256":h('6'),
            "budget_id":"legacy","reconciliation_owner":"synthetic-owner","authority_receipt_sha256":null,"fence_receipt_sha256":null})).unwrap();
        if let Some(s)=&seed {opening=s.opening.clone();opening.source_audit_sha256=audit_sha.clone();assert_eq!(opening.source_authority_sha256,authority);}
        let id = digest(&serde_json::to_value(&opening).unwrap()).unwrap();
        let doc = ActivationDocument {
            schema_version: 1,
            profile: "legacy_operational_activation_v1".into(),
            provenance_profile: "fixed_linux_retirement_v1".into(),
            handoff_id: id.clone(),
            source_authority_sha256: authority,
            target_generation: opening.target_generation.clone(),
            target_store_identity_sha256: opening.target_store_identity_sha256.clone(),
            target_release_sha256: opening.target_release_sha256.clone(),
            budget_id: opening.budget_id.clone(),
            retirement_plan_sha256: p_hash.clone(),
            retirement_receipt_sha256: r_sha,
            retirement_completion_sha256: t_sha,
            capture_manifest_sha256: capture_sha,
            custody_index_sha256: inv_sha,
            obligation_mapping_sha256: h('9'),
            enrollment_sha256: h('0'),
            verifier_sha256: h('7'),
            capabilities: vec![],
        };
        let fence = FenceBinding {
            retirement_plan_sha256: p_hash,
            source_fence_fingerprint_sha256: fence_sha,
            boot_id: p["expected_boot_id"].as_str().unwrap().into(),
            target_generation: opening.target_generation.clone(),
            target_release_sha256: opening.target_release_sha256.clone(),
        };
        (c, doc, fence, opening, id)
    }
    #[test]
    fn complete_synthetic_join_preserves_original_bytes_and_identity_roles() {
        let (c, d, f, o, id) = synthetic();
        let out = verify(&c, &d, &f, &o, &id).unwrap();
        assert_eq!(out.registered_artifact_count, 1);
        assert_eq!(out.registered_artifact_bytes, 17);
        assert_eq!(out.source_event_count, 5);
        assert_eq!(out.evidence_sha256.len(), 13);
        assert_eq!(
            out.capture_completion_sha256,
            hash(&c["capture_completion"])
        );
        // The amendment reference is intentionally not the source identity.
        let p = decode(&c["retirement_plan"], SMALL, false, true).unwrap();
        let selection = decode(&c["producer_selection"], SMALL, false, true).unwrap();
        assert_eq!(
            out.source_authority_sha256,
            "14721417579c6a584efc05f3e88256fb59010fca858136f75f4299a769d87fdf"
        );
        assert_eq!(
            p["authority_sha256"],
            json!("90dc3a1baf614f4c348d528a51fb9d3d0c9d5c51a2b64b64308c3be368d00200")
        );
        assert_eq!(
            selection["source_authority_sha256"],
            json!(out.source_authority_sha256)
        );
        assert_ne!(p["authority_sha256"], json!(out.source_authority_sha256));
        let mut bad = d.clone();
        bad.source_authority_sha256 = p["authority_sha256"].as_str().unwrap().into();
        assert!(verify(&c, &bad, &f, &o, &id).is_err());
    }
    #[test]
    fn staged_activation_uses_same_retirement_dag_with_explicit_version_validation() {
        let (c, mut d, f, o, id) = synthetic();
        let original_controls = c.clone();
        d.schema_version = 3;
        d.profile = lab_core::activation::STAGED_TINY_PROFILE.into();
        d.capabilities = vec![lab_core::activation::Capability::Tiny {
            capability_id: "generated-staged-pair".into(),
            adapter_release_sha256: crate::tiny_release::MIXED_TRAIN.into(),
            evaluation_release_sha256: Some(crate::tiny_release::MIXED_DRAW.into()),
            target_enrollment_sha256: "a".repeat(64),
            maximum_timeout_seconds: 30,
            maximum_input_bytes: 65536,
            maximum_output_bytes: 65536,
            maximum_reservation_nano_usd: lab_accounting::Money::ZERO,
        }];
        lab_core::activation::validate_document(&d).unwrap();
        let good = verify(&c, &d, &f, &o, &id).unwrap();
        assert_eq!(good.source_event_count, 5);
        assert_eq!(c, original_controls);
        for (version, profile) in [(1,lab_core::activation::STAGED_TINY_PROFILE),(2,lab_core::activation::PAIRED_TINY_PROFILE),(3,"legacy_operational_activation_v1"),(4,lab_core::activation::STAGED_TINY_PROFILE)] {
            let mut bad=d.clone();bad.schema_version=version;bad.profile=profile.into();
            assert!(verify(&c,&bad,&f,&o,&id).is_err());
        }
        let mut bad=d.clone();bad.capabilities.clear();assert!(verify(&c,&bad,&f,&o,&id).is_err());
        let mut bad=d.clone();if let lab_core::activation::Capability::Tiny{evaluation_release_sha256,..}=&mut bad.capabilities[0]{*evaluation_release_sha256=None;}
        assert!(verify(&c,&bad,&f,&o,&id).is_err());
        let mut bad=d.clone();bad.provenance_profile="test_fixture_only_v1".into();assert!(verify(&c,&bad,&f,&o,&id).is_err());
        let mut bad=d;bad.retirement_receipt_sha256="f".repeat(64);assert!(verify(&c,&bad,&f,&o,&id).is_err());
    }
    #[test]
    fn olmo_activation_joins_retirement_evidence_with_its_five_role_campaign() {
        use lab_core::{activation, olmo};

        let (controls, legacy, fence, opening, id) = synthetic();
        let pin = "a".repeat(64);
        let stages: BTreeMap<_, _> = olmo::ROLES.into_iter().zip([
            (300, 600, 1_728_000_000_i64),
            (600, 900, 2_592_000_000),
            (1800, 2100, 6_048_000_000),
            (900, 1200, 3_456_000_000),
            (900, 1200, 3_456_000_000),
        ]).map(|(role, (timeout, billable, reservation))| (role, json!({
            "sender_release_sha256": pin, "deployment_sha256": pin,
            "timeout_seconds": timeout, "maximum_billable_seconds": billable,
            "reservation_nano_usd": reservation
        }))).collect();
        let mut doc = legacy.clone();
        doc.schema_version = 7;
        doc.profile = activation::OLMO_PROFILE.into();
        doc.capabilities = vec![activation::Capability::Olmo {
            capability_id: "olmo-three-updates".into(),
            target_enrollment_sha256: pin.clone(),
            campaign: serde_json::from_value(json!({
                "schema": "olmo-three-update-campaign/2", "workspace_readiness_sha256":pin,
                "plan_sha256": olmo::PLAN, "workspace_id": "ac-generated",
                "asset_volume_id": "vo-assets", "scratch_volume_id": "vo-scratch",
                "publication_volume_id": "vo-published", "worker_release_sha256": olmo::WORKER,
                "worker_image_manifest_sha256": olmo::WORKER_IMAGE,
                "rate_evidence_sha256": pin, "stages": stages
            })).unwrap(),
        }];
        let join = |d: &ActivationDocument| verify(&controls, d, &fence, &opening, &id);
        let original = join(&legacy).unwrap();
        assert_eq!(join(&doc).unwrap().evidence_sha256, original.evidence_sha256);

        for (version, profile) in [(6, activation::OLMO_PROFILE), (7, legacy.profile.as_str())] {
            let mut bad = doc.clone();
            bad.schema_version = version;
            bad.profile = profile.into();
            assert!(join(&bad).is_err());
        }
        let mut missing = doc.clone();
        missing.capabilities.clear();
        assert!(join(&missing).is_err());
        let mut different_receipt = doc.clone();
        different_receipt.retirement_receipt_sha256 = pin;
        assert!(join(&different_receipt).is_err());
        let activation::Capability::Olmo { campaign, .. } = &mut doc.capabilities[0] else {
            unreachable!()
        };
        campaign.stages.remove(&olmo::Role::ReadUpdate3);
        assert!(join(&doc).is_err());
    }
    #[test]
    fn whole_join_rejects_rehashed_cross_role_substitutions() {
        let (c, d, f, o, id) = synthetic();
        let plan = decode(&c["retirement_plan"], SMALL, false, true).unwrap();
        // Rebind every affected outer hash so these fail semantic role joins,
        // rather than merely detecting stale bytes in the terminal/document.
        for wrong in [plan["authority_sha256"].clone(), json!("0".repeat(64))] {
            let mut bad = c.clone();
            let mut doc = d.clone();
            let mut selection = decode(&bad["producer_selection"], SMALL, false, true).unwrap();
            selection["source_authority_sha256"] = wrong;
            let raw = bytes(&selection).unwrap();
            let selection_sha = hash(&raw);
            bad.insert("producer_selection".into(), raw);
            let mut terminal = decode(&bad["retirement_completion"], SMALL, false, true).unwrap();
            terminal["selection_sha256"] = json!(selection_sha);
            let raw = bytes(&terminal).unwrap();
            doc.retirement_completion_sha256 = hash(&raw);
            bad.insert("retirement_completion".into(), raw);
            assert!(verify(&bad, &doc, &f, &o, &id).is_err());
        }
        let mut bad = c.clone();
        let mut doc = d.clone();
        let mut receipt = decode(&bad["retirement_receipt"], SMALL, false, true).unwrap();
        receipt["authority_sha256"] = json!(o.source_authority_sha256);
        let raw = bytes(&receipt).unwrap();
        doc.retirement_receipt_sha256 = hash(&raw);
        bad.insert("retirement_receipt".into(), raw);
        let mut terminal = decode(&bad["retirement_completion"], SMALL, false, true).unwrap();
        terminal["retirement_receipt_sha256"] = json!(doc.retirement_receipt_sha256);
        let raw = bytes(&terminal).unwrap();
        doc.retirement_completion_sha256 = hash(&raw);
        bad.insert("retirement_completion".into(), raw);
        assert!(verify(&bad, &doc, &f, &o, &id).is_err());
    }
    #[test]
    fn every_original_is_required_and_outer_success_does_not_replace_it() {
        let (c, d, f, o, id) = synthetic();
        for spec in REQUIRED_EVIDENCE {
            let mut bad = c.clone();
            bad.remove(spec.name);
            assert!(verify(&bad, &d, &f, &o, &id).is_err(), "{}", spec.name);
        }
        let mut bad = c.clone();
        bad.insert("capture_manifest".into(), br#"{"trusted":true}"#.to_vec());
        assert!(verify(&bad, &d, &f, &o, &id).is_err());
        let mut other = d.clone();
        other.custody_index_sha256 = "0".repeat(64);
        assert!(verify(&c, &other, &f, &o, &id).is_err());
        let mut other = f.clone();
        other.source_fence_fingerprint_sha256 = "0".repeat(64);
        assert!(verify(&c, &d, &other, &o, &id).is_err());
        let mut other = o.clone();
        other.source_sequence += 1;
        assert!(verify(&c, &d, &f, &other, &id).is_err());
        let mut bad = c.clone();
        bad.get_mut("capture_completion").unwrap().push(b' ');
        assert!(verify(&bad, &d, &f, &o, &id).is_err());
    }
    #[test]
    fn strict_json_rejects_duplicate_types_trailing_and_depth() {
        for bad in [
            br#"{"x":1,"x":2}"#.as_slice(),
            br#"{"x":NaN}"#,
            br#"{"x":1.0}"#,
            br#"{"x":18446744073709551615}"#,
            br#"{} {}"#,
        ] {
            assert!(decode(bad, SMALL, false, false).is_err());
        }
        let deep = format!("{{\"x\":{}0{}}}", "[".repeat(65), "]".repeat(65));
        assert!(decode(deep.as_bytes(), SMALL, true, false).is_err());
        assert!(decode(b"{\"x\":1}", 4, false, false).is_err());
        assert!(decode(b"{ \"x\":1}", SMALL, false, true).is_err());
        assert!(decode(b"{\"x\":1.0}", SMALL, true, false).is_ok());
        assert!(num(&json!({"n":true}), "n", 10).is_err());
        assert!(num(&json!({"n":1.0}), "n", 10).is_err());
    }
    fn artifact(sha: &str, size: u64) -> Value {
        json!({"sha256":sha,"size_bytes":size,"media_type":"application/octet-stream","visibility":"private","purpose":"synthetic"})
    }
    fn inventories(items: Value) -> (Value, Value, Vec<u8>, Vec<u8>) {
        let raw = bytes(&items).unwrap();
        let rows = items.as_array().unwrap();
        let n = rows.len();
        let total: u64 = rows.iter().map(|v| v["size_bytes"].as_u64().unwrap()).sum();
        let a = json!({"inventory":items,"inventory_sha256":hash(&raw),"count":n,"total_bytes":total,"contents_verified":true});
        let capture = json!({"artifacts":a});
        let audit = json!({"artifacts":{"inventory":items,"inventory_sha256":hash(&raw),"count":n},"historical_timestamp":1.25});
        (
            a,
            audit.clone(),
            bytes(&capture).unwrap(),
            bytes(&audit).unwrap(),
        )
    }
    #[test]
    fn original_inventory_bytes_and_checked_totals() {
        let (a, b, c, d) = inventories(json!([
            artifact(&"a".repeat(64), 7),
            artifact(&"b".repeat(64), 9)
        ]));
        let result = inventory(&a, &b, &c, &d).unwrap();
        assert_eq!((result.1, result.2), (2, 16));
        let changed = String::from_utf8(d)
            .unwrap()
            .replace("\"size_bytes\":7", "\"size_bytes\":8");
        assert!(inventory(&a, &b, &c, changed.as_bytes()).is_err());
        let spaced = String::from_utf8(c.clone())
            .unwrap()
            .replace("\"size_bytes\":7", "\"size_bytes\": 7");
        assert!(inventory(&a, &b, spaced.as_bytes(), &bytes(&b).unwrap()).is_err());
        let mut wrong = a.clone();
        wrong["count"] = json!(2.0);
        assert!(inventory(&wrong, &b, &c, &bytes(&b).unwrap()).is_err());
    }
    #[test]
    fn inventory_rejects_duplicate_order_oversize_and_extra_fields() {
        for rows in [
            json!([artifact(&"a".repeat(64), 1), artifact(&"a".repeat(64), 1)]),
            json!([artifact(&"b".repeat(64), 1), artifact(&"a".repeat(64), 1)]),
            json!([artifact(&"a".repeat(64), MAX_ARTIFACT + 1)]),
            json!((0..5)
                .map(|i| artifact(&format!("{i:064x}"), MAX_ARTIFACT))
                .collect::<Vec<_>>()),
        ] {
            let (a, b, c, d) = inventories(rows);
            assert!(inventory(&a, &b, &c, &d).is_err());
        }
        let mut row = artifact(&"a".repeat(64), 1);
        row["trusted"] = json!(true);
        let (a, b, c, d) = inventories(json!([row]));
        assert!(inventory(&a, &b, &c, &d).is_err());
    }
    #[test]
    fn producer_terminal_is_exact_and_bound_to_selected_originals() {
        let p = json!({"authority_sha256":"a".repeat(64),"target_generation":"generation","target_release_sha256":"b".repeat(64)});
        let authority = "f".repeat(64);
        let mut hashes = BTreeMap::from([
            ("retirement_plan".into(), "c".repeat(64)),
            ("retirement_receipt".into(), "d".repeat(64)),
        ]);
        let s = json!({"schema_version":1,"profile":"legacy_source_retirement_selection_v1","operation_id":"synthetic-only",
            "producer_sha256":RETIREMENT_PRODUCER_SHA256,"retirement_plan_sha256":hashes["retirement_plan"],
            "source_authority_sha256":authority,"target_generation":p["target_generation"],"target_release_sha256":p["target_release_sha256"]});
        hashes.insert("producer_selection".into(), digest(&s).unwrap());
        let t = json!({"schema_version":1,"profile":"legacy_source_retirement_outer_terminal_v1","operation_id":"synthetic-only",
            "selection_sha256":hashes["producer_selection"],"producer_sha256":RETIREMENT_PRODUCER_SHA256,
            "retirement_plan_sha256":hashes["retirement_plan"],"retirement_receipt_sha256":hashes["retirement_receipt"],
            "terminal":"completed","exit_code":0,"stdin_fully_written":true,"output_drained":true,"successful_receipt_returned":true});
        let mut values = BTreeMap::from([
            ("producer_selection", s),
            ("retirement_completion", t.clone()),
        ]);
        assert!(producer_joins(&p, &values, &hashes, &authority).is_ok());
        for (k, v) in [
            ("exit_code", json!(false)),
            ("exit_code", json!(0.0)),
            ("output_drained", json!(false)),
            ("retirement_receipt_sha256", json!("e".repeat(64))),
            ("trusted", json!(true)),
        ] {
            values.insert("retirement_completion", t.clone());
            values.get_mut("retirement_completion").unwrap()[k] = v;
            assert!(producer_joins(&p, &values, &hashes, &authority).is_err());
        }
    }
    #[test]
    fn replay_contract_is_bounded_unique_and_fixed() {
        let names: std::collections::BTreeSet<_> =
            REQUIRED_EVIDENCE.iter().map(|r| r.name).collect();
        assert_eq!(names.len(), REQUIRED_EVIDENCE.len());
        assert_eq!(names.len(), 13);
        for r in REQUIRED_EVIDENCE {
            assert!(r.maximum_bytes <= META);
            if let Some(p) = r.capture_path {
                assert!(!p.starts_with('/') && !p.contains(".."));
            }
        }
    }
}
