//! Numerical use of the three local grants enrolled by the calibration owner.
//! An administrative record may contain independently granted bytes verbatim.
//! This check returns no bytes and cannot be used to read or export a private object.
use crate::{
    activation::{self, Capability},
    conflict,
    execution::{ResourceClass, ScopeEntry},
    provider,
    science::GrantData,
    validate_digest, Entity, LabError, StateReader,
};
use serde_json::json;

pub const PUBLIC_SCOPE_SHA256: &str =
    "836fad4a7d8dd0f830122a199089c6b9e86de574b911da718115335d96c310d0";

// Public receipt identifiers only. No bytes from a private archive are embedded here.
const INPUTS: [(&str, &str, u64); 3] = [
    (
        "6e1e1242b2fc9037706061800453fa061aec0257fbc61d95fc2e3ce134d899a7",
        "cx-fork-source-4c20a1e284f9784c60c98e4cf9cbbf05cbac7adc49140fa3076f8065fd220974",
        477,
    ),
    (
        "3b317518bc0a4ff65558dafc976b4e925e9f20635f558cb3401c13492b16ee4b",
        "cx-fork-source-7af699a0973c2f1051c5bc08004afe34bb5f801c00ab0fc73da2105c6c7ff8a4",
        813,
    ),
    (
        "15a75930d88a96f62fea990f02547159989a1a511fb256c15126c2ac126d504f",
        "cx-fork-source-9f375787f971b160b5f3a783992e6c6db83aae24650806572721c940e5adf110",
        562,
    ),
];

pub fn is_enrolled_input(digest: &str) -> bool {
    INPUTS.iter().any(|(pin, _, _)| *pin == digest)
}

// The owner's closed scope pins the investigation, three grant IDs, object hashes,
// role ordering, resource bounds and budget in its canonical scientific document.
pub fn check_execution_custody(
    reader: &impl StateReader,
    scope: Option<(&str, &str)>,
    investigation_id: &str,
    entry: &ScopeEntry,
    entity: &Entity,
    grant: &GrantData,
) -> Result<(), LabError> {
    let hash = grant.artifact_sha256.as_str();
    let Some((scope_id, PUBLIC_SCOPE_SHA256)) = scope else {
        return provider::require_not_private(reader, hash);
    };
    let key = format!("private_archive:{hash}");
    let Some(marker) = reader.entity(&key)? else {
        return provider::require_not_private(reader, hash);
    };
    check_originals(
        reader,
        scope_id,
        investigation_id,
        entry,
        entity,
        grant,
        &marker,
    )?;
    let refuse = || conflict("calibration requires its active dedicated enrollment");
    let (_, active) = activation::require_active(reader)?.ok_or_else(refuse)?;
    check_capability(
        &active.document.profile,
        &active.document.capabilities,
        scope_id,
        entry,
    )
}

fn check_originals(
    reader: &impl StateReader,
    scope_id: &str,
    investigation_id: &str,
    entry: &ScopeEntry,
    entity: &Entity,
    grant: &GrantData,
    marker: &Entity,
) -> Result<(), LabError> {
    let hash = grant.artifact_sha256.as_str();
    let key = format!("private_archive:{hash}");
    let refuse =
        || conflict("calibration requires the original independently granted numerical inputs");
    if !complete_input(entry, investigation_id, entity, grant)
        || scope_id != format!("cx-calibration-scope-{PUBLIC_SCOPE_SHA256}")
        || reader
            .entity(&format!("private_artifact:{hash}"))?
            .is_some()
        || reader
            .entity(&format!("derived_artifact_requirements:{hash}"))?
            .is_some()
        || reader
            .entity(&format!("investigator_private_request:{hash}"))?
            .is_some()
        || marker.key != key
        || marker.kind != "private_archive"
        || marker.version != 1
        || marker.data
            != json!({"sha256":hash,"bytes":grant.size_bytes,"classification":"legacy_private_archive_v1"})
    {
        return Err(refuse());
    }
    // The two independently produced records must still have their original
    // command provenance. Private imports and provider originals cannot qualify.
    let revoked = reader
        .entity_source_head(&key, "authority.handoff_revoke")?
        .ok_or_else(refuse)?;
    let granted = reader
        .entity_source_head(&entity.key, "science.grant")?
        .ok_or_else(refuse)?;
    validate_digest(&revoked)?;
    validate_digest(&granted)?;
    if revoked == granted || !reader.last_write_precedes(&entity.key, &key)? {
        return Err(refuse());
    }
    Ok(())
}

fn check_capability(
    profile: &str,
    caps: &[Capability],
    scope_id: &str,
    entry: &ScopeEntry,
) -> Result<(), LabError> {
    if profile != activation::CALIBRATION_PROFILE
        || !matches!(caps, [Capability::CatechismCalibration {
            scope_id: enrolled, specification_sha256, instrument_sha256, request_sha256, ..
        }] if enrolled == scope_id && specification_sha256 == &entry.specification_sha256
            && instrument_sha256 == &entry.instrument_sha256 && request_sha256 == &entry.request_sha256)
    {
        return Err(conflict(
            "current activation does not own the numerical calibration inputs",
        ));
    }
    Ok(())
}

fn complete_input(entry: &ScopeEntry, investigation: &str, entity: &Entity, g: &GrantData) -> bool {
    let hashes = [
        &entry.specification_sha256,
        &entry.instrument_sha256,
        &entry.request_sha256,
    ];
    INPUTS
        .iter()
        .zip(hashes)
        .all(|((pin, id, _), actual)| actual == pin && entry.grant_ids.iter().any(|s| s == id))
        && INPUTS.iter().any(|(pin, id, size)| {
            g.artifact_sha256 == *pin && g.grant_id == *id && g.size_bytes == *size
        })
        && g.active
        && g.provider_disclosure == Some(false)
        && g.investigation_id == investigation
        && entity.version == 1
        && entity.kind == "scientific_grant"
        && entity.key == format!("scientific_grant:{}", g.grant_id)
        && entry.resource_class == ResourceClass::Cpu
        && entry.remote_tiny_transport.is_none()
        && entry.source_model_id.is_none()
        && entry.maximum_reservation_nano_usd.get() == super::RESERVATION
        && entry.grant_ids.len() == 3
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    struct Custody {
        rows: BTreeMap<String, Entity>,
        precedes: bool,
        prior_command: String,
    }
    impl StateReader for Custody {
        fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.rows.get(k).cloned())
        }
        fn last_write_precedes(&self, _: &str, _: &str) -> Result<bool, LabError> {
            Ok(self.precedes)
        }
        fn entity_source_head(&self, k: &str, kind: &str) -> Result<Option<String>, LabError> {
            Ok(match (k.split(':').next(), kind) {
                (Some("private_archive"), k) if k == self.prior_command => Some("1".repeat(64)),
                (Some("scientific_grant"), "science.grant") => Some("2".repeat(64)),
                _ => None,
            })
        }
    }
    fn entry() -> ScopeEntry {
        serde_json::from_value(
            json!({"specification_sha256":INPUTS[0].0,"instrument_sha256":INPUTS[1].0,
            "request_sha256":INPUTS[2].0,"grant_ids":INPUTS.map(|r| r.1),"resource_class":"cpu",
            "maximum_reservation_nano_usd":super::super::RESERVATION}),
        )
        .unwrap()
    }
    fn enrolled(e: &ScopeEntry, scope_id: &str) -> Capability {
        Capability::CatechismCalibration {
            capability_id: "instrument".into(),
            scope_id: scope_id.into(),
            execution_id: "execution".into(),
            attempt_id: "attempt".into(),
            worker_id: "worker".into(),
            specification_sha256: e.specification_sha256.clone(),
            instrument_sha256: e.instrument_sha256.clone(),
            request_sha256: e.request_sha256.clone(),
            target_enrollment_sha256: "a".repeat(64),
        }
    }

    #[test]
    fn earlier_local_grants_survive_only_in_the_exact_numerical_computation() {
        let scope_id = format!("cx-calibration-scope-{PUBLIC_SCOPE_SHA256}");
        let e = entry();
        let c = enrolled(&e, &scope_id);
        assert!(check_capability(
            activation::CALIBRATION_PROFILE,
            std::slice::from_ref(&c),
            &scope_id,
            &e
        )
        .is_ok());
        assert!(check_capability("other", std::slice::from_ref(&c), &scope_id, &e).is_err());
        assert!(check_capability(activation::CALIBRATION_PROFILE, &[], &scope_id, &e).is_err());
        assert!(check_capability(
            activation::CALIBRATION_PROFILE,
            std::slice::from_ref(&c),
            "other",
            &e
        )
        .is_err());
        for (pin, id, size) in INPUTS {
            let grant = GrantData {
                grant_id: id.into(),
                investigation_id: "study".into(),
                artifact_sha256: pin.into(),
                active: true,
                size_bytes: size,
                provider_disclosure: Some(false),
            };
            let row = Entity {
                kind: "scientific_grant".into(),
                key: format!("scientific_grant:{id}"),
                version: 1,
                data: serde_json::to_value(&grant).unwrap(),
            };
            let mark = Entity {
                kind: "private_archive".into(),
                key: format!("private_archive:{pin}"),
                version: 1,
                data: json!({"sha256":pin,"bytes":size,"classification":"legacy_private_archive_v1"}),
            };
            let mut db = Custody {
                rows: BTreeMap::from([
                    (mark.key.clone(), mark.clone()),
                    (row.key.clone(), row.clone()),
                ]),
                precedes: true,
                prior_command: "authority.handoff_revoke".into(),
            };
            let check = |db: &Custody, g: &GrantData, x: &ScopeEntry| {
                check_originals(db, &scope_id, "study", x, &row, g, &mark)
            };
            assert!(check(&db, &grant, &e).is_ok());
            assert!(provider::require_not_private(&db, pin).is_err());
            assert!(check_execution_custody(&db, None, "study", &e, &row, &grant).is_err());
            assert!(check_execution_custody(
                &db,
                Some((&scope_id, PUBLIC_SCOPE_SHA256)),
                "study",
                &e,
                &row,
                &grant
            )
            .is_err()); // no current enrolled authority
            for g in [
                GrantData {
                    grant_id: "other".into(),
                    ..grant.clone()
                },
                GrantData {
                    size_bytes: size + 1,
                    ..grant.clone()
                },
                GrantData {
                    artifact_sha256: "a".repeat(64),
                    ..grant.clone()
                },
                GrantData {
                    active: false,
                    ..grant.clone()
                },
                GrantData {
                    provider_disclosure: None,
                    ..grant.clone()
                },
                GrantData {
                    investigation_id: "other".into(),
                    ..grant.clone()
                },
            ] {
                assert!(check(&db, &g, &e).is_err());
            }
            let mut foreign = e.clone();
            foreign.grant_ids[1] = "alias".into();
            assert!(check(&db, &grant, &foreign).is_err());
            foreign = e.clone();
            foreign.resource_class = ResourceClass::Investigator;
            assert!(check(&db, &grant, &foreign).is_err());
            assert!(check_originals(&db, "other", "study", &e, &row, &grant, &mark).is_err());
            db.precedes = false;
            assert!(check(&db, &grant, &e).is_err());
            db.precedes = true;
            db.prior_command = "authority.handoff_import".into();
            assert!(check(&db, &grant, &e).is_err());
            db.prior_command = "authority.handoff_revoke".into();
            for kind in [
                "private_artifact",
                "investigator_private_request",
                "derived_artifact_requirements",
            ] {
                let key = format!("{kind}:{pin}");
                db.rows.insert(key.clone(), mark.clone());
                assert!(check(&db, &grant, &e).is_err());
                db.rows.remove(&key);
            }
        }
    }
}
