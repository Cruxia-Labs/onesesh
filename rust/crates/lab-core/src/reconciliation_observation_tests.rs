use super::*;
use crate::handoff::{ImportedAttemptInput, ImportedExecutionInput};
use lab_accounting::Money;

fn h(c: char) -> String { c.to_string().repeat(64) }
fn original() -> ImportedObligationData {
    ImportedObligationData {
        imported_id: h('a'), handoff_id: h('b'), reconciliation_owner: "director".into(),
        contribution: serde_json::from_value(json!({"nominal_reservation_nano_usd":"5000000000",
            "reserved_nano_usd":"5000000000","spent_nano_usd":"0"})).unwrap(),
        source: ImportedExecutionInput {
            source_execution_id: "old_execution".into(), source_rows_sha256: h('c'),
            source_resource: "investigator".into(), source_status: "uncertain".into(),
            original_reservation_nano_usd: Money::new(5_000_000_000).unwrap(),
            reservation_nano_usd: Money::new(5_000_000_000).unwrap(),
            settled_spend_nano_usd: None, needs_reconciliation: true,
            accepted_result_id: None, replication_of: None,
            artifact_references_sha256: h('d'),
            attempts: vec![ImportedAttemptInput {
                source_attempt_id: "old_attempt".into(), ordinal: 1,
                source_status: "uncertain".into(), reservation_nano_usd: Money::new(5_000_000_000).unwrap(),
                settled: false, known_cost_nano_usd: None, receipt_inventory_sha256: h('e'),
            }],
        },
    }
}
fn plan(o: &ImportedObligationData) -> Plan {
    let a = &o.source.attempts[0];
    Plan {
        schema_version: 1, profile: PLAN_PROFILE.into(), visibility: Visibility::PrivateOnly,
        authority_generation: "generation".into(), observation_id: "next_observation".into(),
        original: OriginalBinding {
            handoff_id: o.handoff_id.clone(), imported_execution_id: o.imported_id.clone(),
            source_execution_id: o.source.source_execution_id.clone(),
            source_attempt_id: a.source_attempt_id.clone(),
            imported_obligation_sha256: crate::exposure::digest(o).unwrap(),
            source_rows_sha256: o.source.source_rows_sha256.clone(),
            artifact_inventory_sha256: o.source.artifact_references_sha256.clone(),
            receipt_inventory_sha256: a.receipt_inventory_sha256.clone(),
            source_attempt_sha256: crate::exposure::digest(a).unwrap(),
        },
        producer_release_sha256: h('f'), instrument_release_sha256: h('1'),
        instrument_contract_sha256: h('2'),
        roles: vec![
            RoleBound { role: PrivateRole::InstrumentReport,
                representation: Representation::InstrumentProjection,
                content_schema_sha256: h('3'), maximum_bytes: 1024 },
            RoleBound { role: PrivateRole::ProducerReceipt,
                representation: Representation::ExactOriginal,
                content_schema_sha256: h('4'), maximum_bytes: 2048 },
        ],
        maximum_manifest_bytes: 4096,
    }
}
fn manifest(p: &Plan) -> Manifest {
    Manifest {
        schema_version: 1, profile: MANIFEST_PROFILE.into(), visibility: Visibility::PrivateOnly,
        authority_generation: p.authority_generation.clone(), observation_id: p.observation_id.clone(),
        plan_sha256: crate::exposure::digest(p).unwrap(), disposition: Disposition::Observed {},
        objects: vec![
            CompleteObject { role: PrivateRole::InstrumentReport, sha256: h('5'), size_bytes: 100 },
            CompleteObject { role: PrivateRole::ProducerReceipt, sha256: h('6'), size_bytes: 200 },
        ],
    }
}

#[test]
fn exact_finite_provision_and_observed_manifest_preserve_original_uncertainty() {
    let o = original(); let before = crate::exposure::digest(&o).unwrap(); let p = plan(&o);
    let provision = validate_plan(&p, &o).unwrap();
    assert_eq!(provision.maximum_unique_payload_bytes, 4096 + 1024 + 2048);
    assert_eq!(provision.maximum_unique_files, 3);
    assert_eq!(provision.maximum_charged_payload_bytes, 2 * (4096 + 1024 + 2048));
    assert_eq!(provision.maximum_charged_files, 6);
    let m = manifest(&p); let raw = manifest_bytes(&p, &o, &m).unwrap();
    assert_eq!(serde_json::from_slice::<Manifest>(&raw).unwrap(), m);
    assert_eq!(raw, canonical_record_bytes(&serde_json::to_value(m).unwrap()).unwrap());
    assert_eq!(crate::exposure::digest(&o).unwrap(), before);
    assert_eq!(o.source.source_status, "uncertain");
    assert_eq!(o.source.reservation_nano_usd.get(), 5_000_000_000);
    assert!(!o.source.attempts[0].settled);
    assert_eq!(o.source.attempts[0].known_cost_nano_usd, None);
}

#[test]
fn partial_observation_has_explicit_disposition_and_never_accepts_missing_role_bytes() {
    let o = original(); let p = plan(&o); let mut m = manifest(&p);
    m.objects.pop();
    assert!(manifest_bytes(&p, &o, &m).is_err());
    m.disposition = Disposition::Unavailable { role: PrivateRole::ProducerReceipt,
        reason: UnavailableReason::NotPresent };
    assert!(manifest_bytes(&p, &o, &m).is_ok());
    m.disposition = Disposition::Oversized { role: PrivateRole::ProducerReceipt,
        observed_at_least_bytes: 2049 };
    assert!(manifest_bytes(&p, &o, &m).is_ok());
    m.objects.push(manifest(&p).objects.pop().unwrap());
    assert!(manifest_bytes(&p, &o, &m).is_err());
    m.objects.clear();
    m.disposition = Disposition::Uncertain { reason: UncertainReason::ReadInterrupted };
    assert!(manifest_bytes(&p, &o, &m).is_ok());
}

#[test]
fn changed_source_or_rehashed_substitution_cannot_bind_to_actual_original() {
    let o = original(); let p = plan(&o);
    for pointer in ["/handoff_id", "/imported_id", "/source/source_execution_id",
        "/source/source_rows_sha256", "/source/artifact_references_sha256",
        "/source/attempts/0/source_attempt_id", "/source/attempts/0/receipt_inventory_sha256"] {
        let mut v = serde_json::to_value(&o).unwrap(); *v.pointer_mut(pointer).unwrap() = json!(h('9'));
        let changed: ImportedObligationData = serde_json::from_value(v).unwrap();
        assert!(validate_plan(&p, &changed).is_err(), "{pointer}");
        let rebound = plan(&changed);
        assert!(validate_plan(&rebound, &o).is_err(), "rehashed {pointer}");
    }
    let mut changed = o.clone(); changed.source.attempts.clear();
    assert!(validate_plan(&p, &changed).is_err());
    let mut changed = o.clone(); changed.source.attempts.push(changed.source.attempts[0].clone());
    let rebound = plan(&changed);
    assert!(validate_plan(&rebound, &changed).is_err());
}

#[test]
fn new_observation_cannot_reuse_an_original_identity() {
    let o = original();
    for id in [&o.handoff_id, &o.imported_id, &o.source.source_execution_id,
        &o.source.attempts[0].source_attempt_id] {
        let mut p = plan(&o); p.observation_id = id.clone();
        assert!(validate_plan(&p, &o).is_err());
    }
}

#[test]
fn manifest_rejects_rebinding_producer_instrument_generation_and_changed_selection() {
    let o = original(); let p = plan(&o); let m = manifest(&p);
    for pointer in ["/producer_release_sha256", "/instrument_release_sha256",
        "/instrument_contract_sha256", "/roles/0/content_schema_sha256"] {
        let mut v = serde_json::to_value(&p).unwrap(); *v.pointer_mut(pointer).unwrap() = json!(h('9'));
        let changed: Plan = serde_json::from_value(v).unwrap();
        assert!(validate_plan(&changed, &o).is_ok()); // Selection alone is not authority.
        assert!(manifest_bytes(&changed, &o, &m).is_err());
    }
    for pointer in ["/authority_generation", "/observation_id", "/plan_sha256"] {
        let mut v = serde_json::to_value(&m).unwrap(); *v.pointer_mut(pointer).unwrap() = json!(h('9'));
        assert!(manifest_bytes(&p, &o, &serde_json::from_value(v).unwrap()).is_err());
    }
}

#[test]
fn strict_private_roles_reject_duplicates_unknowns_paths_and_disclosure_flags() {
    let o = original(); let p = plan(&o);
    let mut roles = p.roles.clone(); roles.reverse();
    assert!(validate_plan(&Plan { roles, ..p.clone() }, &o).is_err());
    let mut duplicate = p.clone(); duplicate.roles.push(duplicate.roles[1].clone());
    assert!(validate_plan(&duplicate, &o).is_err());
    let mut v = serde_json::to_value(&p).unwrap(); v["visibility"] = json!("public");
    assert!(serde_json::from_value::<Plan>(v).is_err());
    let mut v = serde_json::to_value(&p).unwrap(); v["path"] = json!("/owner/selected");
    assert!(serde_json::from_value::<Plan>(v).is_err());
    let mut v = serde_json::to_value(&p).unwrap(); v["roles"][0]["role"] = json!("credential");
    assert!(serde_json::from_value::<Plan>(v).is_err());
    let mut v = serde_json::to_value(&p).unwrap(); v["roles"][0]["representation"] = json!("truncated_original");
    assert!(serde_json::from_value::<Plan>(v).is_err());
    let mut v = serde_json::to_value(&p).unwrap(); v["roles"][0]["maximum_bytes"] = json!(true);
    assert!(serde_json::from_value::<Plan>(v).is_err());
    let mut v = serde_json::to_value(manifest(&p)).unwrap(); v["settled"] = json!(true);
    assert!(serde_json::from_value::<Manifest>(v).is_err());
    let mut v = serde_json::to_value(manifest(&p)).unwrap(); v["disposition"]["terminal"] = json!(true);
    assert!(serde_json::from_value::<Manifest>(v).is_err());
}

#[test]
fn finite_limits_include_manifest_and_never_expand_with_original_attempt_count() {
    let o = original(); let p = plan(&o); let provision = validate_plan(&p, &o).unwrap();
    let mut expanded = o.clone();
    for i in 2..=61 {
        let mut a = expanded.source.attempts[0].clone();
        a.source_attempt_id = format!("other_{i}"); a.ordinal = i;
        expanded.source.attempts.push(a);
    }
    let v = validate_plan(&plan(&expanded), &expanded).unwrap();
    assert_eq!(v.maximum_charged_payload_bytes, provision.maximum_charged_payload_bytes);
    assert_eq!(v.maximum_charged_files, provision.maximum_charged_files);
    for n in [0, MAX_ROLE_BYTES + 1, u64::MAX] {
        let mut changed = p.clone(); changed.roles[0].maximum_bytes = n;
        assert!(validate_plan(&changed, &o).is_err());
    }
    for n in [0, MIN_MANIFEST_BYTES - 1, MAX_MANIFEST_BYTES + 1, u64::MAX] {
        let mut changed = p.clone(); changed.maximum_manifest_bytes = n;
        assert!(validate_plan(&changed, &o).is_err());
    }
    let mut changed = p.clone(); changed.roles.clear();
    assert!(validate_plan(&changed, &o).is_err());
}

#[test]
fn complete_objects_require_declared_roles_bounds_and_consistent_hash_lengths() {
    let o = original(); let p = plan(&o);
    for n in [0, 1025, u64::MAX] {
        let mut m = manifest(&p); m.objects[0].size_bytes = n;
        assert!(manifest_bytes(&p, &o, &m).is_err());
    }
    let mut m = manifest(&p); m.objects[0].role = PrivateRole::BillingEvidence;
    assert!(manifest_bytes(&p, &o, &m).is_err());
    let mut m = manifest(&p); m.objects[1].sha256 = m.objects[0].sha256.clone();
    assert!(manifest_bytes(&p, &o, &m).is_err());
    m.objects[1].size_bytes = m.objects[0].size_bytes;
    assert!(manifest_bytes(&p, &o, &m).is_ok()); // Exact dedup remains possible.
    let mut m = manifest(&p); m.objects[0].sha256 = "bad".into();
    assert!(manifest_bytes(&p, &o, &m).is_err());
    let mut m = manifest(&p); m.objects.reverse();
    assert!(manifest_bytes(&p, &o, &m).is_err());
}

#[test]
fn oversized_requires_a_declared_exceeded_role_without_partial_acceptance() {
    let o = original(); let p = plan(&o); let mut m = manifest(&p); m.objects.pop();
    for size in [0, 2048] {
        m.disposition = Disposition::Oversized { role: PrivateRole::ProducerReceipt,
            observed_at_least_bytes: size };
        assert!(manifest_bytes(&p, &o, &m).is_err());
    }
    m.disposition = Disposition::Oversized { role: PrivateRole::BillingEvidence,
        observed_at_least_bytes: 9999 };
    assert!(manifest_bytes(&p, &o, &m).is_err());
    m.disposition = Disposition::Unavailable { role: PrivateRole::BillingEvidence,
        reason: UnavailableReason::ProducerUnqualified };
    assert!(manifest_bytes(&p, &o, &m).is_err());
}

#[test]
fn finite_observation_does_not_expose_a_command_or_transition_path() {
    let o = original(); let p = plan(&o); let m = manifest(&p);
    let raw = manifest_bytes(&p, &o, &m).unwrap();
    let command = Envelope { schema_version: 2, command_id: "invented_custody_command".into(),
        expected_head: None, preconditions: BTreeMap::new(),
        command_type: "reconciliation_observation.retain".into(),
        payload: serde_json::from_slice(&raw).unwrap() };
    assert!(crate::validate_envelope(&command).is_err());
}

#[test]
fn every_disposition_rejects_extra_fields_and_observed_wire_bytes_are_unchanged() {
    for disposition in [
        Disposition::Observed {},
        Disposition::Unavailable { role: PrivateRole::ProducerReceipt,
            reason: UnavailableReason::NotPresent },
        Disposition::Oversized { role: PrivateRole::ProducerReceipt,
            observed_at_least_bytes: 2049 },
        Disposition::Uncertain { reason: UncertainReason::ReadInterrupted },
    ] {
        let value = serde_json::to_value(&disposition).unwrap();
        assert_eq!(serde_json::from_value::<Disposition>(value.clone()).unwrap(), disposition);
        for extra in ["terminal", "settled", "authorized", "partial", "raw_error"] {
            let mut changed = value.clone(); changed[extra] = json!(true);
            assert!(serde_json::from_value::<Disposition>(changed).is_err(), "{value}: {extra}");
        }
    }
    assert_eq!(canonical_record_bytes(&serde_json::to_value(Disposition::Observed {}).unwrap()).unwrap(),
        br#"{"status":"observed"}"#.to_vec());
}
