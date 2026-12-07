//! Pure stdin/stdout preparation of an initial complete Unsupported mapping.
//! No Store, verifier capability, clock, filesystem, network or dispatch API.
use lab_accounting::legacy_exposure::AttemptRef;
use lab_core::{canonical_record_bytes, decode_record_json, exposure, handoff};
use serde_json::{json, Value};
use std::{collections::BTreeSet, io::{self, Read, Write}, process::ExitCode};

const MAX_INPUT: usize = 1024 * 1024;
const MAX_OUTPUT: usize = 1024 * 1024;
type Prepared<T> = Result<T, &'static str>;

fn prepare_bindings(bindings: &exposure::Bindings) -> Prepared<Value> {
    if bindings.current.is_some() || bindings.previous.is_some() {
        return Err("initial_mapping_only");
    }
    if bindings.obligations.is_empty()
        || bindings.obligations.len() > handoff::MAX_EXECUTIONS
        || bindings.obligations.windows(2).any(|w| w[0].key >= w[1].key)
        || bindings.obligations.iter().any(|e| e.kind != "imported_obligation")
    {
        return Err("source_rows_refused");
    }
    let opening: handoff::HandoffData = serde_json::from_value(bindings.opening.data.clone())
        .map_err(|_| "opening_refused")?;
    let pointer: handoff::CurrentData = serde_json::from_value(bindings.handoff_pointer.data.clone())
        .map_err(|_| "opening_refused")?;
    handoff::validate_document(&opening.document).map_err(|_| "opening_refused")?;
    if bindings.opening.version != 1 || bindings.opening.kind != "authority_handoff"
        || bindings.opening.key != format!("authority_handoff:{}", opening.handoff_id)
        || exposure::digest(&opening.document).map_err(|_| "opening_refused")? != opening.handoff_id
        || bindings.handoff_pointer.version != 1
        || bindings.handoff_pointer.key != handoff::CURRENT_KEY
        || bindings.handoff_pointer.kind != "authority_handoff_current"
        || pointer.handoff_id != opening.handoff_id
        || pointer.source_authority_sha256 != opening.document.source_authority_sha256
        || pointer.target_generation != opening.document.target_generation
        || pointer.budget_id != opening.document.budget_id
        || bindings.budget.key != format!("budget:{}", pointer.budget_id)
        || bindings.budget.kind != "budget" || bindings.budget.version == 0
        || opening.imported_execution_ids.len() != bindings.obligations.len()
        || opening.imported_execution_ids.iter().collect::<BTreeSet<_>>().len()
            != opening.imported_execution_ids.len()
    {
        return Err("opening_binding_refused");
    }

    // The authoritative implementation owns all source facts and hashes.
    // Do not independently derive its inventory or recompute legacy row facts.
    let source = exposure::source_inventory(bindings).map_err(|_| "source_inventory_refused")?;
    let source_sha256 = exposure::digest(&source).map_err(|_| "source_inventory_refused")?;
    let mut execution_ids = Vec::new();
    let mut members = Vec::new();
    let mut attempts = BTreeSet::new();
    for execution in &source.executions {
        if execution.attempts.is_empty() || execution.attempts.len() > handoff::MAX_ATTEMPTS_PER_EXECUTION {
            return Err("attempt_coverage_refused");
        }
        execution_ids.push(execution.execution_id.clone());
        for attempt in &execution.attempts {
            if !attempts.insert(attempt.attempt_id.clone()) || members.len() >= handoff::MAX_ATTEMPTS {
                return Err("attempt_identity_refused");
            }
            members.push(AttemptRef { execution_id: execution.execution_id.clone(), attempt_id: attempt.attempt_id.clone() });
        }
    }
    execution_ids.sort();
    members.sort();
    if execution_ids.windows(2).any(|w| w[0] == w[1]) || members.windows(2).any(|w| w[0] == w[1]) {
        return Err("source_identity_refused");
    }
    let document = exposure::MappingDocument {
        schema_version: 1,
        profile: "inherited_exposure_mapping_v1".into(),
        handoff_id: opening.handoff_id,
        source_inventory_sha256: source_sha256.clone(),
        groups: vec![exposure::GroupSelection {
            group_id: "inherited_portfolio_v1".into(), execution_ids, members, fact_sha256: None,
        }],
    };
    let mapping_sha256 = exposure::digest(&document).map_err(|_| "mapping_codec_refused")?;
    let mapping_bytes = canonical_record_bytes(&serde_json::to_value(&document).map_err(|_| "mapping_codec_refused")?)
        .map_err(|_| "mapping_codec_refused")?;
    let mapping_json = String::from_utf8(mapping_bytes).map_err(|_| "mapping_codec_refused")?;
    Ok(json!({
        "schema_version": 1, "profile": "initial_inherited_exposure_preparation_v1",
        "bindings_sha256": exposure::digest(bindings).map_err(|_| "input_codec_refused")?,
        "source_inventory": source, "source_inventory_sha256": source_sha256,
        "mapping_document": document, "mapping_sha256": mapping_sha256,
        "mapping_canonical_json": mapping_json,
        "preparation_only": true, "source_authenticated": false,
        "financial_qualification": false, "dispatch_authorized": false
    }))
}

fn prepare(raw: &[u8]) -> Prepared<Vec<u8>> {
    if raw.is_empty() || raw.len() > MAX_INPUT { return Err("input_bound"); }
    let value = decode_record_json(raw).map_err(|_| "input_codec_refused")?;
    let keys = ["handoff_pointer", "opening", "obligations", "budget", "current", "previous"];
    if !value.as_object().is_some_and(|v| v.len() == keys.len() && keys.iter().all(|k| v.contains_key(*k))) {
        return Err("input_fields_refused");
    }
    let bindings: exposure::Bindings = serde_json::from_value(value).map_err(|_| "input_fields_refused")?;
    let output = canonical_record_bytes(&prepare_bindings(&bindings)?).map_err(|_| "output_codec_refused")?;
    if output.len() > MAX_OUTPUT { return Err("output_bound"); }
    Ok(output)
}

fn run() -> Prepared<()> {
    if std::env::args_os().len() != 1 { return Err("arguments_refused"); }
    let mut raw = Vec::new();
    io::stdin().lock().take((MAX_INPUT + 1) as u64).read_to_end(&mut raw).map_err(|_| "input_unavailable")?;
    let output = prepare(&raw)?;
    let mut stdout = io::stdout().lock();
    stdout.write_all(&output).and_then(|_| stdout.flush()).map_err(|_| "output_unavailable")
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(_) => {
            eprintln!("Inherited exposure preparation refused; no authority or effects changed.");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_accounting::{Authority, IndexedBudget, Money};
    use lab_core::Entity;

    fn hash(n: u8) -> String { format!("{n:02x}").repeat(32) }
    fn total(n: u32) -> lab_accounting::Total { n.to_string().try_into().unwrap() }
    fn entity(kind: &str, id: &str, data: Value) -> Entity {
        Entity { key: format!("{kind}:{id}"), version: 1, kind: kind.into(), data }
    }
    fn fixture() -> exposure::Bindings {
        // Generated bookkeeping metadata only, never a source-authentication proof.
        let document = handoff::HandoffDocument {
            schema_version: 1, profile: handoff::PROFILE.into(), source_authority_sha256: hash(1),
            source_original_sha256: hash(2), source_export_sha256: hash(3), source_audit_sha256: hash(4),
            source_logical_sha256: hash(5), source_schema_sha256: hash(6), source_codec: "generated-json-v1".into(),
            source_head: hash(7), source_sequence: 12, verifier_sha256: hash(8), target_generation: "generated".into(),
            target_store_identity_sha256: hash(9), target_release_sha256: hash(10), budget_id: "alpha".into(),
            reconciliation_owner: "generated-owner".into(), authority_receipt_sha256: None, fence_receipt_sha256: None,
        };
        let id = exposure::digest(&document).unwrap();
        let authority = Authority::new(Money::new(1000).unwrap(), Money::new(100).unwrap()).unwrap();
        let totals = IndexedBudget { nominal_reservation_nano_usd: total(7), reserved_nano_usd: total(7), spent_nano_usd: total(3) };
        let mut obligations = Vec::new();
        for (original, attempt_id, settled) in [("original-a", "attempt-a", true), ("original-b", "attempt-b", false)] {
            let imported_id = handoff::imported_id(&document.source_authority_sha256, original);
            let source = handoff::ImportedExecutionInput {
                source_execution_id: original.into(), source_rows_sha256: hash(11), source_resource: "cpu".into(),
                source_status: (if settled { "completed" } else { "uncertain" }).into(),
                original_reservation_nano_usd: Money::new(7).unwrap(),
                reservation_nano_usd: Money::new(if settled { 0 } else { 7 }).unwrap(),
                settled_spend_nano_usd: settled.then(|| Money::new(3).unwrap()), needs_reconciliation: !settled,
                accepted_result_id: None, replication_of: None, artifact_references_sha256: hash(12),
                attempts: vec![handoff::ImportedAttemptInput {
                    source_attempt_id: attempt_id.into(), ordinal: 1,
                    source_status: (if settled { "completed" } else { "uncertain" }).into(),
                    reservation_nano_usd: Money::new(7).unwrap(), settled,
                    known_cost_nano_usd: settled.then(|| Money::new(3).unwrap()), receipt_inventory_sha256: hash(13),
                }],
            };
            let contribution = IndexedBudget { nominal_reservation_nano_usd: total(if settled { 0 } else { 7 }),
                reserved_nano_usd: total(if settled { 0 } else { 7 }), spent_nano_usd: total(if settled { 3 } else { 0 }) };
            obligations.push(entity("imported_obligation", &imported_id, serde_json::to_value(handoff::ImportedObligationData {
                imported_id: imported_id.clone(), handoff_id: id.clone(), source, contribution,
                reconciliation_owner: "generated-owner".into(),
            }).unwrap()));
        }
        obligations.sort_by(|a, b| a.key.cmp(&b.key));
        let pointer = handoff::CurrentData { handoff_id: id.clone(), source_authority_sha256: document.source_authority_sha256.clone(),
            budget_id: "alpha".into(), target_generation: "generated".into() };
        let opening = handoff::HandoffData { handoff_id: id.clone(), document: document.clone(), authority: authority.clone(),
            opening_totals: totals.clone(), imported_execution_ids: obligations.iter().map(|e| e.key.split_once(':').unwrap().1.into()).collect(),
            restrictions_id: id.clone(), private_objects: vec![] };
        exposure::Bindings {
            handoff_pointer: entity("authority_handoff_current", "active", serde_json::to_value(pointer).unwrap()),
            opening: entity("authority_handoff", &id, serde_json::to_value(opening).unwrap()), obligations,
            budget: entity("budget", "alpha", json!({"budget_id":"alpha", "approval_sha256":hash(4), "authority":authority,
                "totals":totals,"opening":{"handoff_id":id,"source_authority_sha256":hash(1),"snapshot_sha256":hash(2)}})),
            current: None, previous: None,
        }
    }

    #[test]
    fn exact_library_inventory_and_canonical_mapping_preserve_every_source_member() {
        let b = fixture(); let original = b.clone(); let output = prepare_bindings(&b).unwrap();
        let source = exposure::source_inventory(&b).unwrap();
        assert_eq!(output["source_inventory"], serde_json::to_value(&source).unwrap());
        assert_eq!(output["source_inventory_sha256"], exposure::digest(&source).unwrap());
        let mapping: exposure::MappingDocument = serde_json::from_value(output["mapping_document"].clone()).unwrap();
        assert_eq!(mapping.groups[0].group_id, "inherited_portfolio_v1"); assert!(mapping.groups[0].fact_sha256.is_none());
        assert_eq!(mapping.groups[0].execution_ids, vec!["original-a", "original-b"]);
        assert_eq!(mapping.groups[0].members.len(), 2);
        assert_eq!(output["mapping_sha256"], exposure::digest(&mapping).unwrap());
        let exact_mapping = canonical_record_bytes(&output["mapping_document"]).unwrap();
        assert_eq!(output["mapping_canonical_json"].as_str().unwrap().as_bytes(), exact_mapping.as_slice());
        assert_eq!(b, original); assert_eq!(output["dispatch_authorized"], false);
        let raw = canonical_record_bytes(&serde_json::to_value(&b).unwrap()).unwrap();
        assert_eq!(decode_record_json(&prepare(&raw).unwrap()).unwrap(), output);
    }

    #[test]
    fn dropped_duplicated_and_unsorted_source_rows_are_refused() {
        let b = fixture(); let mut bad = b.clone(); bad.obligations.pop();
        assert!(exposure::source_inventory(&bad).is_err()); assert!(prepare_bindings(&bad).is_err());
        let mut bad = b.clone(); bad.obligations.push(bad.obligations[0].clone());
        assert!(prepare_bindings(&bad).is_err());
        let mut bad = b; bad.obligations.reverse(); assert!(prepare_bindings(&bad).is_err());
    }

    #[test]
    fn duplicate_real_attempt_identity_is_refused_without_deduplicating_it() {
        let mut b = fixture();
        let duplicate = b.obligations[0].data["source"]["attempts"][0]["source_attempt_id"].clone();
        b.obligations[1].data["source"]["attempts"][0]["source_attempt_id"] = duplicate;
        assert!(prepare_bindings(&b).is_err());
    }

    #[test]
    fn either_current_or_previous_mapping_blocks_initial_preparation() {
        let b = fixture(); let existing = entity("inherited_exposure", &hash(20), json!({"generated":true}));
        for (current, previous) in [(Some(existing.clone()), None), (None, Some(existing.clone())), (Some(existing.clone()), Some(existing))] {
            let mut bad = b.clone(); bad.current = current; bad.previous = previous;
            assert_eq!(prepare_bindings(&bad), Err("initial_mapping_only"));
        }
    }

    #[test]
    fn closed_input_rejects_missing_unknown_duplicate_and_oversize_documents() {
        let value = serde_json::to_value(fixture()).unwrap();
        for key in ["current", "previous"] {
            let mut bad = value.clone(); bad.as_object_mut().unwrap().remove(key);
            assert!(prepare(&canonical_record_bytes(&bad).unwrap()).is_err());
        }
        let mut bad = value; bad["extra"] = json!(true);
        assert!(prepare(&canonical_record_bytes(&bad).unwrap()).is_err());
        assert!(prepare(b"{\"current\":null,\"current\":null}").is_err());
        assert!(prepare(&vec![b' '; MAX_INPUT + 1]).is_err());
    }
}
