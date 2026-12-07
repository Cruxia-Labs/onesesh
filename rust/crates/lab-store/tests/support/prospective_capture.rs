//! Authority-layer fixture. The Store supplies a committed numerical collection,
//! source index, active input grants and accepted report. The overlay projects
//! the parent identity and a matching forecast, allocation and source execution.
//! No provider call, parent load, 4,096-update child or live receipt is asserted.
use super::prospective_result_reads::accepted_result_fixture;
use crate::Store;
use lab_core::{
    development_draw, evaluation,
    investigator_tools::{prediction, prospective},
    provider, Entity, LabError, StateReader,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Clone)]
struct Overlay<'a> {
    store: &'a Store,
    rows: BTreeMap<String, Option<Entity>>,
}
impl StateReader for Overlay<'_> {
    fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
        match self.rows.get(key) {
            Some(row) => Ok(row.clone()),
            None => self.store.entity(key),
        }
    }
}
impl Overlay<'_> {
    fn record(&mut self, kind: &str, id: &str, data: Value) {
        let key = format!("{kind}:{id}");
        self.rows.insert(
            key.clone(),
            Some(Entity {
                key,
                kind: kind.into(),
                version: 1,
                data,
            }),
        );
    }
    fn change(&mut self, key: &str, field: &str, value: Value) {
        let mut row = self.entity(key).unwrap().unwrap();
        row.data[field] = value;
        self.rows.insert(key.into(), Some(row));
    }
    fn omit(&mut self, key: &str) {
        self.rows.insert(key.into(), None);
    }
}

fn parent_projection(
    store: &Store,
    mut accepted: evaluation::AcceptedEvaluationData,
) -> (Overlay<'_>, evaluation::AcceptedEvaluationData) {
    let mut reader = Overlay {
        store,
        rows: BTreeMap::new(),
    };
    let boundary = &accepted
        .prospective_draw
        .as_ref()
        .unwrap()
        .descriptor
        .boundary_sha256;
    // Only derive the protocol descriptor for this synthetic receipt. This fixture
    // never creates data or executes either numerical worker.
    let draw = development_draw::derive("capture-fixture", boundary, boundary, false).unwrap();
    accepted.prospective_draw = Some(draw.clone());
    let checkpoint = evaluation::PARENT_CHECKPOINT_SHA;
    let digest = &draw.descriptor.boundary_sha256;
    let plan = json!({"profile":prediction::DRAW_PLAN_PROFILE,"metric":"post_edit_mse",
        "comparator":"child_vs_unchanged_parent","parent_execution_id":"eval-e","child_execution_id":"future-child",
        "parent_checkpoint_sha256":checkpoint,"intervention_sha256":digest});
    let plan_bytes = lab_core::canonical_record_bytes(&plan).unwrap();
    let plan_hash = sagrada_lab::sha256(&plan_bytes);
    prediction::Plan::from_bytes(&plan_bytes).unwrap();
    accepted.source=serde_json::from_value(json!({"kind":"unchanged_parent",
        "tensor_digest":accepted.model_tensor_digest,"checkpoint":{"sha256":checkpoint,"size_bytes":1},
        "manifest":{"sha256":evaluation::PARENT_MANIFEST_SHA,"size_bytes":1}})).unwrap();
    accepted.operational_plan_sha256 = plan_hash.clone();
    reader.record("accepted_evaluation", "ev", json!(accepted));
    reader.change("execution:eval-e", "source_model", Value::Null);
    reader.change("execution:eval-e", "plan_sha256", json!(plan_hash));
    reader.change("investigation:i", "accepted_plan_sha256", json!(plan_hash));
    reader.record(
        "scientific_grant",
        "plan-grant",
        json!({"grant_id":"plan-grant","investigation_id":"i",
        "active":true,"size_bytes":plan_bytes.len(),"artifact_sha256":plan_hash}),
    );
    reader.change(
        "execution:e",
        "grant_bindings",
        json!([{"grant_id":"plan-grant","version":1,"artifact_sha256":plan_hash}]),
    );
    reader.change("execution:e", "plan_sha256", json!(plan_hash));
    reader.change("execution:e", "resource_class", json!("investigator"));
    reader.change("execution:e", "first_collection_id", json!("forecast-c"));
    let source = reader.entity("execution:e").unwrap().unwrap().data;
    let artifacts: Vec<_> = [
        "transport_metadata",
        "raw_body",
        "normalized_report",
        "continuation",
    ]
    .iter()
    .map(|slot| json!({"slot":slot,"artifact_sha256":digest,"size_bytes":1}))
    .collect();
    let (model, format) = lab_core::investigator::route_identity("anthropic_direct").unwrap();
    reader.record("provider_collection","forecast-c",json!({"collection_id":"forecast-c",
        "live_qualified":false,"tools_authorized":false,"continuation_authorized":false,"payload_complete":true,
        "binding":{"authority_generation":"capture-fixture","investigator_id":"agent","investigator_request_version":1,
        "execution_id":"e","attempt_id":"a","worker_id":"w","specification_sha256":source["specification_sha256"],
        "instrument_sha256":source["instrument_sha256"],"request_sha256":source["request_sha256"],
        "consumption_command_id":"consume","consumption_sequence":1,"receipt_sha256":digest,"receipt_bytes":1,
        "artifacts":artifacts,"route":"anthropic_direct","model":model,"continuation_format":format,"outcome":"completed",
        "transport_profile":provider::LIVE_TRANSPORT_PROFILE,"adapter_release_sha256":digest,
        "observed_tool_call_count":1,"account_reference":"projected-account"}}));
    reader.record("investigation_prediction","i",json!({"schema_version":1,"investigation_id":"i",
        "investigator_id":"agent","human_session_id":"s","transport_profile":provider::LIVE_TRANSPORT_PROFILE,
        "prediction_command_id":"forecast","source_execution_id":"e","source_collection_id":"forecast-c",
        "source_attempt_id":"a","source_request_sha256":source["request_sha256"],"source_normalized_sha256":digest,
        "source_receipt_sha256":digest,"plan_sha256":plan_hash,"comparison":plan,
        "plan_grant_id":"plan-grant","result_id":"result","batch_id":"batch","call_index":0}));
    reader.record("development_draw","i",json!({"schema_version":1,"session_id":"s","investigation_id":"i",
        "investigator_id":"agent","prediction_command_id":"forecast","prediction_sequence":2,"prediction_head":digest,
        "prediction_request_hash":digest,"plan_sha256":plan_hash,"comparison":plan,"source_collection_id":"forecast-c",
        "transport_profile":provider::LIVE_TRANSPORT_PROFILE,"numerical_release_sha256":development_draw::RELEASE,"draw":draw}));
    reader.record(
        "development_draw_target",
        "eval-e",
        json!({"investigation_id":"i","arm":"parent"}),
    );
    reader.record(
        "development_draw_seed",
        &draw.descriptor.seed.to_string(),
        json!({"investigation_id":"i","descriptor_sha256":draw.descriptor_sha256}),
    );
    (reader, accepted)
}

#[test]
fn accepted_parent_capture_requires_its_current_plan_and_input_grants_and_every_draw_index() {
    let home = tempfile::tempdir().unwrap();
    let (store, base) = accepted_result_fixture(home.path());
    let (reader, expected) = parent_projection(&store, base);
    let read = |r: &Overlay<'_>| prospective::accepted(r, "agent", "i", "eval-c");
    assert_eq!(read(&reader).unwrap(), Some(expected.clone()));
    assert!(prospective::accepted(&reader, "other-investigator", "i", "eval-c").is_err());
    for id in ["eval-evaluation_data", "plan-grant"] {
        let mut faulty = reader.clone();
        faulty.change(&format!("scientific_grant:{id}"), "active", json!(false));
        assert!(read(&faulty).is_err(), "{id} revoked");
    }
    let seed = format!(
        "development_draw_seed:{}",
        expected.prospective_draw.as_ref().unwrap().descriptor.seed
    );
    for key in [
        seed.as_str(),
        "development_draw:i",
        "development_draw_target:eval-e",
        "investigation_prediction:i",
        &evaluation::source_key("eval-c"),
        "accepted_evaluation:ev",
    ] {
        let mut faulty = reader.clone();
        faulty.omit(key);
        assert!(read(&faulty).is_err(), "{key} omitted");
    }
    let mut no_forecast = reader.clone();
    no_forecast.omit("development_draw_target:eval-e");
    no_forecast.omit("investigation_prediction:i");
    assert!(
        read(&no_forecast).is_err(),
        "retained V3 must never downgrade to legacy"
    );

    // Keep the seed index, descriptor hash and accepted draw mutually consistent.
    // An ineligible fixture draw must still be refused under these matching facts.
    let boundary = &expected
        .prospective_draw
        .as_ref()
        .unwrap()
        .descriptor
        .boundary_sha256;
    let fixture = development_draw::derive("capture-test", boundary, boundary, true).unwrap();
    let mut wrong = reader.clone();
    wrong.change("development_draw:i", "draw", json!(fixture));
    wrong.change("accepted_evaluation:ev", "prospective_draw", json!(fixture));
    wrong.record(
        "development_draw_seed",
        &fixture.descriptor.seed.to_string(),
        json!({
        "investigation_id":"i","descriptor_sha256":fixture.descriptor_sha256}),
    );
    assert!(
        read(&wrong).is_err(),
        "matching fixture metadata may not authorize an episode"
    );
}

#[test]
fn accepted_round_result_resolves_its_own_forecast_grants_and_seed() {
    let home = tempfile::tempdir().unwrap();
    let (store, base) = accepted_result_fixture(home.path());
    let (mut reader, expected) = parent_projection(&store, base);
    let round = lab_core::development_round::Location::round("i", &expected.operational_plan_sha256).unwrap();
    for (legacy, kind) in [("investigation_prediction:i", round.prediction_kind()), ("development_draw:i", round.draw_kind())] {
        let data = reader.entity(legacy).unwrap().unwrap().data;
        reader.record(kind, &round.id, data);
        reader.change(legacy, "plan_sha256", json!("a".repeat(64)));
        reader.change(legacy, "investigator_id", json!("first-investigator"));
    }
    let seed = expected.prospective_draw.as_ref().unwrap().descriptor.seed;
    let seed_key = format!("development_draw_seed:{seed}");
    for key in ["development_draw_target:eval-e", &seed_key] {
        reader.change(key, "round_plan_sha256", json!(expected.operational_plan_sha256));
    }
    let read = |r: &Overlay<'_>| prospective::accepted(r, "agent", "i", "eval-c");
    // A new plan may authorize new work while an earlier, already admitted
    // assessment is still being collected and delivered to its original owner.
    reader.change("investigation:i", "accepted_plan_sha256", json!("f".repeat(64)));
    let transition_for = |key: &str| lab_core::Transition {
        writes: vec![reader.entity(key).unwrap().unwrap()],
        outcome: json!({}),
    };
    let acceptance = transition_for("accepted_evaluation:ev");
    let mut new_admission = transition_for("execution:eval-e");
    new_admission.writes[0].version = 1;
    crate::development_draw::check_transition(&reader, &store.artifacts, &acceptance).unwrap();
    let mut revoked = reader.clone();
    revoked.change("scientific_grant:plan-grant", "active", json!(false));
    assert!(crate::development_draw::check_transition(&revoked, &store.artifacts, &acceptance).is_err());
    assert!(crate::development_draw::check_transition(&reader, &store.artifacts, &new_admission).is_err());
    assert_eq!(read(&reader).unwrap(), Some(expected));
    assert!(prospective::accepted(&reader, "first-investigator", "i", "eval-c").is_err());
    for key in ["development_draw_target:eval-e", &seed_key] {
        let mut wrong = reader.clone();
        wrong.change(key, "round_plan_sha256", json!("a".repeat(64)));
        assert!(read(&wrong).is_err());
    }
}
