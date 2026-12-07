//! Consumed fixed inert transport fixtures and private provider custody.
//! No live transport, credentials, route qualification, or tool execution.
use lab_core::{Envelope, LabError};
use lab_store::{
    context::ContextAdmission,
    execution::{ExecutionAdmission, StartAdmission, VerifiedExecutionCommand},
    investigator::{InvestigatorAdmission, VerifiedInvestigatorCommand},
    provider::{
        ProviderCollectionAdmission, ProviderInvocation, ProviderReport, TransportAcknowledgement,
    },
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::path::Path;

const GENERATION: &str = "investigator-store-tests";
const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HISTORY: &[u8] = include_bytes!("../../sagrada-lab/fixtures/empty-history.json");

#[test]
fn episode_progress_projects_retained_provider_ownership_without_private_bodies() {
    for (outcome, profile) in [("completed", "bridge"), ("refused", "bridge"), ("incomplete", "bridge"), ("uncertain", "bridge"), ("completed", "")] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", profile, "investigator");
        let permit = if profile == "bridge" { start_fixed(&mut f).2 } else { start(&mut f) };
        let completion = permit.invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", outcome))
        }).unwrap();
        collect(&mut f, completion);
        let progress = f.store.episode_progress("s", "i", None).unwrap();
        let row = &progress["executions"]["items"][0];
        assert_eq!(row["execution_id"], "e");
        assert_eq!(row["investigation_id"], "i");
        assert_eq!(row["recipient"], json!({"kind":"investigator_request","investigator_id":"agent","human_delivery":"not_projected"}));
        assert_eq!(row["reservation_nano_usd"], "100");
        assert_eq!(row["effective_hold_nano_usd"], "100");
        assert_eq!(row["settled_spend_nano_usd"], "0");
        assert_eq!(row["has_open_obligation"], true);
        assert_eq!(row["attempts"][0]["settled"], false);
        assert_eq!(row["attempts"][0]["collection"], json!({
            "entity_key":"provider_collection:collection","collection_id":"collection",
            "outcome":outcome,"verification":"retained_binding","origin":"fixture"
        }));
        if outcome == "uncertain" {
            assert_eq!(row["status"], "uncertain");
            assert_eq!(row["attempts"][0]["status"], "start_consumed");
        }
        if outcome == "completed" && profile == "bridge" {
            // Optional output is exclusively generated disposable fixture data.
            // It lets the independent UI parser consume actual Rust serialization.
            if let Some(path) = std::env::var_os("LAB_EPISODE_PROGRESS_FIXTURE_OUT") {
                std::fs::write(path, serde_json::to_vec_pretty(&json!({
                    "progress":progress,"episode_return":f.store.episode_return("s", "i").unwrap()
                })).unwrap()).unwrap();
            }
        }
        observe_provider_cost(&mut f, "progress-zero-cost", 0);
        let known_zero = f.store.episode_progress("s", "i", None).unwrap();
        assert_eq!(known_zero["executions"]["items"][0]["attempts"][0]["known_cost_nano_usd"], "0");
        observe_provider_cost(&mut f, "progress-observed-cost", 150);
        let progress = f.store.episode_progress("s", "i", None).unwrap();
        let row = &progress["executions"]["items"][0];
        assert_eq!(row["attempts"][0]["known_cost_nano_usd"], "150");
        assert_eq!(row["effective_hold_nano_usd"], "150");
        assert_eq!(row["settled_spend_nano_usd"], "0");
        grant(&mut f.store, "source", &f.source, false);
        let revoked = f.store.episode_progress("s", "i", None).unwrap();
        assert_eq!(revoked["executions"], progress["executions"]);
        let text = revoked.to_string();
        for forbidden in [f.source.as_str(), "private_continuation", "request_sha256", "document_json", "raw_response"] {
            assert!(!text.contains(forbidden));
        }
        f.store.verify().unwrap();
        drop(f);
        let reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(reopened.episode_progress("s", "i", None).unwrap(), revoked);
    }
}

#[path = "support/live_provider_contract.rs"]
mod live_provider_contract;
#[path = "support/provider_billing.rs"]
mod provider_billing;
#[path = "support/provider_storage.rs"]
mod provider_storage;
#[path = "support/cold_kimi_queue.rs"]
mod cold_kimi_queue;
#[path = "support/record_tool_races.rs"]
mod record_tool_races;

fn command(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|key| {
                (
                    (*key).into(),
                    store.entity(key).unwrap().map_or(0, |e| e.version),
                )
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let envelope = command(store, id, kind, payload, keys);
    store.execute(&envelope).unwrap();
}
fn science(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let envelope = command(store, id, kind, payload, keys);
    let proof = match store.scientific_admission(&envelope).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        _ => panic!("new scientific command expected"),
    };
    store.execute_scientific(proof).unwrap();
}
fn grant(store: &mut Store, id: &str, hash: &str, active: bool) {
    science(
        store,
        &format!("grant-{id}-{active}"),
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":active}),
        &[&format!("scientific_grant:{id}")],
    );
}
fn retained_json(store: &Store, value: &Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(value).unwrap())
        .unwrap()
        .sha256
}
fn execution_proof(
    store: &Store,
    command: &Envelope,
) -> Result<VerifiedExecutionCommand, LabError> {
    match store.execution_admission(command)? {
        ExecutionAdmission::Pending(snapshot) => snapshot.verify(),
        _ => panic!("new execution proof expected"),
    }
}
fn execute(store: &mut Store, command: &Envelope) -> Receipt {
    let proof = execution_proof(store, command).unwrap();
    store.execute_execution(proof).unwrap()
}
fn investigator_proof(
    store: &Store,
    command: &Envelope,
) -> Result<VerifiedInvestigatorCommand, LabError> {
    match store.investigator_admission(command)? {
        InvestigatorAdmission::Pending(snapshot) => snapshot.verify(),
        _ => panic!("new investigator proof expected"),
    }
}

struct Fixture {
    store: Store,
    source: String,
}
impl Fixture {
    fn new(root: &Path, route: &str, defect: &str, resource: &str) -> Self {
        let mut store = Store::create(&root.join("lab.db"), GENERATION).unwrap();
        ordinary(
            &mut store,
            "session",
            "session.create",
            json!({"session_id":"s"}),
            &[],
        );
        ordinary(
            &mut store,
            "investigation",
            "investigation.create",
            json!({"session_id":"s","investigation_id":"i","question":"Which generated evidence is supplied?"}),
            &[],
        );
        ordinary(
            &mut store,
            "message",
            "message.append",
            json!({"session_id":"s","message_id":"m","content":"Compare the admitted development evidence and state limitations."}),
            &[],
        );
        ordinary(
            &mut store,
            "plan",
            "plan.accept",
            json!({"investigation_id":"i","plan_sha256":PLAN}),
            &["investigation:i"],
        );
        ordinary(
            &mut store,
            "mode",
            "investigation.mode",
            json!({"investigation_id":"i","mode":"execution"}),
            &["investigation:i"],
        );
        let genesis = store.artifacts().put(HISTORY).unwrap();
        science(
            &mut store,
            "genesis",
            "science.initialize",
            json!({"investigation_id":"i","history_sha256":genesis.sha256}),
            &["scientific_head:i"],
        );
        let source = store
            .artifacts()
            .put(b"Generated evidence for ownership tests; no capability claim.")
            .unwrap()
            .sha256;
        grant(&mut store, "source", &source, true);
        let mut context = command(
            &store,
            "retain-context",
            "context.retain",
            json!({"context_id":"c","investigation_id":"i","message_ids":["m"],
                "inventory_grant_ids":["source"],"include_scientific_head":true,"route":route,
                "max_output_tokens":256,"max_source_bytes":1048576,
                "ordered_ids":["scientific_head","grant:source"],"pinned_ids":[],"excluded_ids":[]}),
            &[
                "research_context:c",
                "message:m",
                "scientific_head:i",
                "scientific_grant:source",
            ],
        );
        if defect == "tools" {
            context.payload["tool_policy"] = json!({"schema_version":1,"profile":"lab_read_tools_v1","evidence_grant_ids":["source"],"executions":[],"max_result_bytes":1048576});
        }
        if matches!(defect, "forecast_tools" | "live_followup") {
            context.payload["tool_policy"] = json!({"schema_version":4,"profile":lab_core::investigator_tools::prediction::PROFILE,
                "evidence_grant_ids":["source"],"executions":[],"max_result_bytes":1048576});
        }
        if defect == "record_tools" {
            record_tool_races::prepare_context(&mut store, &mut context);
        }
        let compiled = match store.context_admission(&context).unwrap() {
            ContextAdmission::Pending(snapshot) => snapshot.compile().unwrap(),
            _ => panic!("new context expected"),
        };
        store.execute_context(compiled).unwrap();
        let context = store.entity("research_context:c").unwrap().unwrap();
        let request = context.data["request_sha256"].as_str().unwrap().to_owned();
        let (model, format) = lab_core::investigator::route_identity(route).unwrap();
        let mut spec_value = json!({"schema_version":1,"kind":"investigator_provider_v1",
            "route":route,"model":model,"continuation_format":format,"request_sha256":request});
        let mut instrument_value = json!({"schema_version":1,"profile":"investigator_provider_v1",
            "route":route,"model":model,"continuation_format":format});
        match defect {
            "spec_model" => spec_value["model"] = json!("unapproved-model"),
            "spec_occurrence" => spec_value["investigator_id"] = json!("agent"),
            "instrument_extra" => instrument_value["verified"] = json!(true),
            "instrument_route" => instrument_value["route"] = json!("openrouter-any"),
            "bridge" => {
                instrument_value = json!({"schema_version":1,
                "profile":"investigator_provider_bridge_v1","route":route,"model":model,
                "continuation_format":format,"transport_profile":"fixed_fixture_v1",
                "adapter_release_sha256":sagrada_lab::sha256(b"generated-fixed-provider-fixture-v1"),
                "timeout_seconds":60})
            }
            "live_contract" | "live_followup" => {
                // Trusted generated transport injection, never an actual HTTP response.
                instrument_value = json!({"schema_version":2,
                "profile":"investigator_provider_bridge_v1","route":route,"model":model,
                "continuation_format":format,"transport_profile":"live_http_once_v1",
                "adapter_release_sha256":sagrada_lab::sha256(b"generated-live-contract-verifier"),
                "account_reference":"generated-alpha-account","timeout_seconds":60})
            }
            "" | "omit_source" | "tools" | "record_tools" | "forecast_tools" => {}
            _ => panic!("unknown fixture defect"),
        }
        let spec = retained_json(&store, &spec_value);
        let instrument = if resource == "cpu" {
            store
                .artifacts()
                .put(b"Inert local CPU control; no external operation.")
                .unwrap()
                .sha256
        } else {
            retained_json(&store, &instrument_value)
        };
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument),
            ("request", &request),
        ] {
            grant(&mut store, id, hash, true);
        }
        let approval = retained_json(
            &store,
            &json!({"schema_version":1,"budget_id":"b",
            "ceiling_nano_usd":1000,"released_nano_usd":1000}),
        );
        let install = command(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b"],
        );
        execute(&mut store, &install);
        let grants = if defect == "omit_source" {
            json!(["spec", "instrument", "request"])
        } else {
            json!(["spec", "instrument", "request", "source"])
        };
        let scope = retained_json(
            &store,
            &json!({"schema_version":1,"investigation_id":"i",
            "plan_sha256":PLAN,"budget_id":"b","entries":[{"specification_sha256":spec,
            "instrument_sha256":instrument,"request_sha256":request,"resource_class":resource,
            "maximum_reservation_nano_usd":100,"grant_ids":grants}]}),
        );
        let admit = command(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &[
                "execution_scope:scope",
                "investigation:i",
                "budget:b",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
                "scientific_grant:source",
            ],
        );
        execute(&mut store, &admit);
        let submit = command(
            &store,
            "submit",
            "execution.submit",
            json!({"execution_id":"e","attempt_id":"a","scope_id":"scope",
                "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,
                "resource_class":resource,"reservation_nano_usd":100,"replication_of":null}),
            &[
                "execution_scope:scope",
                "budget:b",
                "execution:e",
                "attempt:a",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
                "scientific_grant:source",
            ],
        );
        execute(&mut store, &submit);
        Self { store, source }
    }
    fn open_command(&self) -> Envelope {
        command(
            &self.store,
            "open",
            "investigator.open",
            json!({"investigator_id":"agent","context_id":"c","allowance":3}),
            &[
                "investigator_session:agent",
                "research_context:c",
                "scientific_grant:source",
            ],
        )
    }
    fn open(&mut self) -> Receipt {
        let cmd = self.open_command();
        let proof = investigator_proof(&self.store, &cmd).unwrap();
        self.store.execute_investigator(proof).unwrap()
    }
    fn bind_command(&self) -> Envelope {
        command(
            &self.store,
            "bind",
            "investigator.bind_request",
            json!({"investigator_id":"agent","execution_id":"e","attempt_id":"a"}),
            &[
                "investigator_session:agent",
                "investigator_request:e",
                "research_context:c",
                "execution:e",
                "attempt:a",
                "scientific_head:i",
                "scientific_grant:source",
                "scientific_grant:spec",
                "scientific_grant:instrument",
                "scientific_grant:request",
            ],
        )
    }
    fn bind(&mut self) -> Receipt {
        let command = self.bind_command();
        let proof = investigator_proof(&self.store, &command).unwrap();
        self.store.execute_investigator(proof).unwrap()
    }
    fn attempt_command(&self, id: &str, kind: &str) -> Envelope {
        command(
            &self.store,
            id,
            kind,
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a"],
        )
    }
}

fn fixture_report(invocation: &ProviderInvocation, route: &str, outcome: &str) -> ProviderReport {
    let (raw, normalized, continuation): (&[u8], &[u8], Option<&[u8]>) = match (route, outcome) {
        ("anthropic_direct", "completed") => (
            include_bytes!("../fixtures/provider-v1/fable-raw.json"),
            include_bytes!("../fixtures/provider-v1/fable-report.json"),
            Some(include_bytes!(
                "../fixtures/provider-v1/fable-continuation.json"
            )),
        ),
        ("openrouter_inferencenet", "completed") => (
            include_bytes!("../fixtures/provider-v1/kimi-raw.json"),
            include_bytes!("../fixtures/provider-v1/kimi-report.json"),
            Some(include_bytes!(
                "../fixtures/provider-v1/kimi-continuation.json"
            )),
        ),
        ("anthropic_direct", "refused") => (
            include_bytes!("../fixtures/provider-v1/fable-refused-raw.json"),
            include_bytes!("../fixtures/provider-v1/fable-refused-report.json"),
            Some(include_bytes!(
                "../fixtures/provider-v1/fable-refused-continuation.json"
            )),
        ),
        ("anthropic_direct", "incomplete") => (
            include_bytes!("../fixtures/provider-v1/fable-incomplete-raw.json"),
            include_bytes!("../fixtures/provider-v1/fable-incomplete-report.json"),
            Some(include_bytes!(
                "../fixtures/provider-v1/fable-incomplete-continuation.json"
            )),
        ),
        ("anthropic_direct", "uncertain") => (
            include_bytes!("../fixtures/provider-v1/fable-uncertain-raw.json"),
            include_bytes!("../fixtures/provider-v1/fable-uncertain-report.json"),
            None,
        ),
        _ => panic!("unsupported inert fixture"),
    };
    // The generated provider response is fixed; bind the pure normalizer's
    // report to this exact disposable request. No live response is claimed.
    let mut report: Value = serde_json::from_slice(normalized).unwrap();
    report["request_sha256"] = json!(sagrada_lab::sha256(&invocation.request_bytes));
    ProviderReport {
        account_reference: None,
        transport: TransportAcknowledgement {
            status: 200,
            headers: BTreeMap::from([(
                "request-id".into(),
                if route == "anthropic_direct" {
                    "generated-fable-request".into()
                } else {
                    "generated-kimi-request".into()
                },
            )]),
            body: raw.to_vec(),
        },
        normalized_report: serde_json::to_vec(&report).unwrap(),
        private_continuation: continuation.map(<[u8]>::to_vec),
        adapter_release_sha256: invocation.instrument.as_ref().map_or_else(
            || sagrada_lab::sha256(b"generated-inert-provider-fixture-v1"),
            |instrument| instrument.adapter_release_sha256.clone(),
        ),
        transport_profile: invocation.instrument.as_ref().map_or_else(
            || "inert_fixture_v1".into(),
            |instrument| instrument.transport_profile.clone(),
        ),
    }
}
fn start(f: &mut Fixture) -> lab_store::execution::StartPermit {
    f.open();
    f.bind();
    let execution = f.store.entity("execution:e").unwrap().unwrap();
    let bytes = f
        .store
        .artifacts()
        .read(execution.data["instrument_sha256"].as_str().unwrap())
        .unwrap();
    if lab_core::provider::decode_instrument(&bytes)
        .unwrap()
        .is_some_and(|i| i.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE)
    {
        provider_storage::install_and_reserve(f);
    }
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let consume = f.attempt_command("consume", "attempt.consume_start");
    let proof = execution_proof(&f.store, &consume).unwrap();
    match f.store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("new consumed start expected"),
    }
}
fn collection_command(f: &Fixture) -> Envelope {
    command(
        &f.store,
        "collect",
        "attempt.collect_provider",
        json!({"attempt_id":"a","collection_id":"collection"}),
        &[
            "attempt:a",
            "execution:e",
            "investigator_session:agent",
            "investigator_request:e",
            "provider_collection:collection",
        ],
    )
}
fn collect(f: &mut Fixture, completion: lab_store::provider::ProviderCompletion) -> Receipt {
    let command = collection_command(f);
    let proof = match f
        .store
        .provider_collection_admission(&command, completion)
        .unwrap()
    {
        ProviderCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
        _ => panic!("new collection expected"),
    };
    f.store.execute_provider(proof).unwrap()
}
fn assert_held(f: &Fixture) {
    let budget = f.store.entity("budget:b").unwrap().unwrap();
    assert_eq!(budget.data["totals"]["reserved_nano_usd"], "100");
    assert_eq!(budget.data["totals"]["spent_nano_usd"], "0");
}

#[test]
fn proved_unsent_closure_releases_only_bound_capacity_and_preserves_response_count() {
    use lab_core::provider::{decide_cancel_unsent, UnsentEvidence, CANCEL_UNSENT};
    use lab_core::{Entity, StateReader};

    struct View<'a> {
        store: &'a Store,
        writes: BTreeMap<String, Entity>,
    }
    impl StateReader for View<'_> {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            match self.writes.get(key) {
                Some(entity) => Ok(Some(entity.clone())),
                None => self.store.entity(key),
            }
        }
    }
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(temp.path(), "anthropic_direct", "", "investigator");
    drop(start(&mut f));
    let original = f.store.entity("investigator_session:agent").unwrap().unwrap();
    let execution = f.store.entity("execution:e").unwrap().unwrap();
    let proof_hash = "b".repeat(64);
    let cmd = command(&f.store, "cancel-unsent", CANCEL_UNSENT,
        json!({"attempt_id":"a","closure_id":"closed","proof_sha256":proof_hash}),
        &["attempt:a","investigator_request:e","investigator_session:agent","provider_unsent:closed"]);
    assert!(f.store.execute(&cmd).is_err());
    let evidence = UnsentEvidence {
        attempt_id: "a".into(),
        execution_id: "e".into(),
        worker_id: f.store.entity("attempt:a").unwrap().unwrap().data["worker_id"].as_str().unwrap().into(),
        consumption_command_id: "consume".into(),
        request_sha256: execution.data["request_sha256"].as_str().unwrap().into(),
        proof_sha256: proof_hash,
    };
    {
        let mut view = View { store: &f.store, writes: BTreeMap::new() };
        let mut wrong = evidence.clone();
        wrong.worker_id = "another-worker".into();
        assert!(decide_cancel_unsent(&cmd, &view, &wrong).is_err());
        let change = decide_cancel_unsent(&cmd, &view, &evidence).unwrap();
        assert_eq!(change.outcome["status"], "cancelled_unsent");
        view.writes = change.writes.into_iter().map(|entity| (entity.key.clone(), entity)).collect();
        assert_eq!(view.writes["budget:b"].data["totals"]["reserved_nano_usd"], "0");
        assert_eq!(view.writes["budget:b"].data["totals"]["spent_nano_usd"], "0");
        assert_eq!(view.writes["resource_capacity:investigator"].data["active_attempt_ids"], json!([]));
        assert_eq!(view.writes[&format!("worker:{}", evidence.worker_id)].data["active_attempt_id"], Value::Null);
        let (_, attempt) = lab_core::execution::attempt(&view, "a").unwrap();
        assert_eq!(attempt.status, lab_core::execution::AttemptStatus::CancelledUnsent);
        let (session, _) = lab_core::investigator::session(&view, "agent").unwrap();
        assert_eq!(session.data["consumed_responses"], original.data["consumed_responses"]);
        assert_eq!(session.data["provider_receipt"], "cancelled_unsent");
        assert!(decide_cancel_unsent(&cmd, &view, &evidence).is_err());
    }
    observe_provider_cost(&mut f, "later-cost", 1);
    let view = View { store: &f.store, writes: BTreeMap::new() };
    assert!(decide_cancel_unsent(&cmd, &view, &evidence).is_err());
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires a disposable Linux container and a root-owned proof directory"]
fn installed_unsent_proof_commits_once_and_replays() {
    installed_unsent_recovery("anthropic_direct");
    #[cfg(feature = "activation-test-fixtures")]
    installed_unsent_recovery("openrouter_inferencenet");
}

#[cfg(target_os = "linux")]
fn installed_unsent_recovery(route: &str) {
    use std::fs::{self, OpenOptions};
    use std::io::Write;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    use lab_core::provider::CANCEL_UNSENT;
    let proof_directory = Path::new("/etc/research-lab/provider-unsent");
    // The disposable build supplies an empty, dedicated tmpfs at this path.
    assert!(fs::read_dir(proof_directory.parent().unwrap()).unwrap().next().is_none());
    fs::create_dir(proof_directory).unwrap();
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), route, "live_contract", "investigator");
    drop(start(&mut f));
    #[cfg(feature = "activation-test-fixtures")]
    if route == "openrouter_inferencenet" {
        assert!(f.store.fixture_kimi_serial_balance("generated-alpha-account", 0).is_err());
    }
    ordinary(&mut f.store, "pause-for-unsent", "lab.pause", json!({"paused":true}), &["lab:control"]);
    let exec = f.store.entity("execution:e").unwrap().unwrap();
    let receipt = f.store.receipt("consume").unwrap().unwrap();
    let info = f.store.info().unwrap();
    let proof = lab_core::canonical_record_bytes(&json!({
        "schema_version":1,"profile":"fenced_provider_pretransport_refusal_v1",
        "generation":GENERATION,"command_id":"close-unsent","closure_id":"closed",
        "expected_head":info.head,"attempt_id":"a","execution_id":"e","worker_id":"w",
        "consumption_command_id":"consume","consumption_sequence":receipt.sequence,
        "consumption_head":receipt.head,"request_sha256":exec.data["request_sha256"],
        "instrument_sha256":exec.data["instrument_sha256"],
        "adapter_release_sha256":sagrada_lab::sha256(b"generated-live-contract-verifier"),
        "sender_config_sha256":"1".repeat(64),"sender_source_sha256":"2".repeat(64),
        "input_sha256":"3".repeat(64),"diagnostic_sha256":"4".repeat(64),"diagnostic_code":"binding_fields"
    })).unwrap();
    let hash = sagrada_lab::sha256(&proof);
    let path = proof_directory.join(format!("{hash}.json"));
    let mut file = OpenOptions::new().write(true).create_new(true).mode(0o600).open(&path).unwrap();
    file.write_all(&proof).unwrap();
    file.sync_all().unwrap();
    let mut cmd = command(&f.store, "close-unsent", CANCEL_UNSENT,
        json!({"attempt_id":"a","closure_id":"closed","proof_sha256":hash}),
        &["lab:control","attempt:a","investigator_request:e","investigator_session:agent","provider_unsent:closed"]);
    cmd.expected_head = Some(info.head);
    assert!(f.store.close_provider_unsent(&cmd, &path).is_err());
    file.set_permissions(fs::Permissions::from_mode(0o444)).unwrap();
    drop(file);
    let result = f.store.close_provider_unsent(&cmd, &path).unwrap();
    assert_eq!(result.outcome["status"], "cancelled_unsent");
    assert_eq!(f.store.close_provider_unsent(&cmd, &path).unwrap(), result);
    f.store.verify().unwrap();
    drop(f.store);
    fs::remove_file(path).unwrap();
    fs::remove_dir(proof_directory).unwrap();
    let reopened = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
    assert_eq!(reopened.receipt("close-unsent").unwrap().unwrap(), result);
    assert_eq!(reopened.entity("attempt:a").unwrap().unwrap().data["status"], "cancelled_unsent");
    #[cfg(feature = "activation-test-fixtures")]
    if route == "openrouter_inferencenet" {
        reopened.fixture_kimi_reservation_available("generated-alpha-account").unwrap();
        reopened.fixture_kimi_serial_balance("generated-alpha-account", 0).unwrap();
        assert!(reopened.fixture_kimi_serial_balance("generated-alpha-account", 1).is_err());
    }
    let progress = reopened.episode_progress("s", "i", None).unwrap();
    let attempt = &progress["executions"]["items"][0]["attempts"][0];
    assert_eq!(attempt["collection"], Value::Null);
    assert_eq!(attempt["reconciliation"]["outcome"], "cancelled_unsent");
}

fn observe_provider_cost(f: &mut Fixture, id: &str, cost: u64) {
    let hash = retained_json(
        &f.store,
        &json!({"schema_version":1,"execution_id":"e",
        "attempt_id":"a","cumulative_nano_usd":cost,
        "source_reference":"Generated observation; not verified provider billing."}),
    );
    let cmd = command(
        &f.store,
        id,
        "observation.cost",
        json!({"execution_id":"e","attempt_id":"a","observation_id":id,"artifact_sha256":hash}),
        &["execution:e", &format!("cost_observation:{id}")],
    );
    execute(&mut f.store, &cmd);
}

#[test]
fn provider_collection_reads_current_cost_and_conflict_without_rebasing_ownership() {
    use lab_store::provider_recovery::collection_command;
    for timing in [
        "before_admission",
        "after_publish",
        "conflict_after_publish",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
        let (consume, consumed, permit) = start_fixed(&mut f);
        let original_consumed = consumed.clone();
        let collect = collection_command(&consume, &consumed).unwrap();
        let original_collect = collect.clone();
        let completion = permit
            .invoke_provider(|invocation| {
                Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
            })
            .unwrap();
        if timing == "before_admission" {
            observe_provider_cost(&mut f, "cost", 150);
        }
        let proof = match f
            .store
            .provider_collection_admission(&collect, completion)
            .unwrap()
        {
            ProviderCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
            _ => panic!("new completion expected"),
        };
        if timing != "before_admission" {
            observe_provider_cost(&mut f, "cost", 150);
        }
        if timing == "conflict_after_publish" {
            let hash = f
                .store
                .artifacts()
                .put(b"Generated contradictory provider observation.")
                .unwrap()
                .sha256;
            let conflict = command(
                &f.store,
                "conflict",
                "execution.conflict",
                json!({"execution_id":"e","conflict_id":"conflict","artifact_sha256":hash}),
                &["execution:e", "execution_conflict:conflict"],
            );
            execute(&mut f.store, &conflict);
        }
        let receipt = f.store.execute_provider(proof).unwrap();
        assert_eq!(collect, original_collect);
        assert_eq!(
            f.store.receipt(&consume.command_id).unwrap().unwrap(),
            original_consumed
        );
        assert_eq!(receipt.command_id, collect.command_id);
        let execution = f.store.entity("execution:e").unwrap().unwrap();
        assert_eq!(
            execution.data["ledger"]["attempts"][0]["known_cost_nano_usd"],
            150
        );
        assert_eq!(execution.data["ledger"]["attempts"][0]["settled"], false);
        assert_eq!(
            execution.data["hard_conflict"],
            timing == "conflict_after_publish"
        );
        assert_eq!(
            execution.data["ledger"]["needs_reconciliation"],
            timing == "conflict_after_publish"
        );
        let budget = f.store.entity("budget:b").unwrap().unwrap();
        assert_eq!(budget.data["totals"]["reserved_nano_usd"], "150");
        assert_eq!(budget.data["totals"]["spent_nano_usd"], "0");
        assert_eq!(
            f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
            Value::Null
        );
        assert_eq!(
            f.store
                .provider_collection_receipt(&collect)
                .unwrap()
                .unwrap(),
            receipt
        );
        f.store.verify().unwrap();
        drop(f.store);
        let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(store.entity("execution:e").unwrap().unwrap(), execution);
    }
}

#[test]
fn explicit_execution_cas_is_still_strict_while_generated_collection_uses_stable_owner() {
    use lab_store::provider_recovery::collection_command;
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    let (consume, consumed, permit) = start_fixed(&mut f);
    let mut strict = collection_command(&consume, &consumed).unwrap();
    strict.preconditions.insert(
        "execution:e".into(),
        f.store.entity("execution:e").unwrap().unwrap().version,
    );
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    let proof = match f
        .store
        .provider_collection_admission(&strict, completion)
        .unwrap()
    {
        ProviderCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
        _ => panic!("new completion expected"),
    };
    observe_provider_cost(&mut f, "cost", 150);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_provider(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(
        f.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    assert!(f
        .store
        .provider_collection_receipt(&strict)
        .unwrap()
        .is_none());
}

fn start_fixed(f: &mut Fixture) -> (Envelope, Receipt, lab_store::execution::StartPermit) {
    f.open();
    f.bind();
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let consume = f.attempt_command("consume", "attempt.consume_start");
    let proof = execution_proof(&f.store, &consume).unwrap();
    assert_eq!(
        proof.provider_instrument().unwrap().transport_profile,
        "fixed_fixture_v1"
    );
    assert!(!proof.provider_request_bytes().unwrap().is_empty());
    match f.store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { receipt, permit } => (consume, receipt, permit),
        _ => panic!("fresh start expected"),
    }
}

#[test]
fn fixed_provider_recovery_preserves_exact_consumption_and_collects_after_pause_revocation() {
    // Generated trusted reports exercise Store ownership only. Actual bridge
    // process/acknowledgement provenance is qualified by the daemon fixtures.
    use lab_store::provider_recovery::{collection_command, ProviderRecoveryAdmission};
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), route, "bridge", "investigator");
        let (consume, consumed, permit) = start_fixed(&mut f);
        let expected_collection = collection_command(&consume, &consumed).unwrap();
        assert_eq!(expected_collection.preconditions.len(), 4);
        assert!(!expected_collection
            .preconditions
            .contains_key("execution:e"));
        assert!(consumed.outcome["provider_collection_preconditions"]
            .get("execution:e")
            .is_some());
        let lost_completion = permit
            .invoke_provider(|invocation| {
                assert!(invocation.start_deadline.is_some());
                assert!(invocation.instrument.is_some());
                Ok(fixture_report(&invocation, route, "completed"))
            })
            .unwrap();
        drop(lost_completion);
        ordinary(
            &mut f.store,
            "pause",
            "investigation.mode",
            json!({"investigation_id":"i","mode":"planning"}),
            &["investigation:i"],
        );
        grant(&mut f.store, "source", &f.source.clone(), false);
        let before = f.store.info().unwrap();
        drop(f.store);
        f.store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
        let recover = match f.store.provider_recovery_admission(&consume).unwrap() {
            ProviderRecoveryAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
            _ => panic!("uncommitted result expected"),
        };
        assert_eq!(f.store.info().unwrap(), before);
        assert_eq!(recover.instrument().transport_profile, "fixed_fixture_v1");
        let (collect, completion) = recover
            .verify_completed(|invocation| {
                assert!(invocation.start_deadline.is_none());
                assert_eq!(invocation.ticket.consumption_sequence, consumed.sequence);
                Ok(fixture_report(&invocation, route, "completed"))
            })
            .unwrap();
        assert_eq!(collect, expected_collection);
        let verified = match f
            .store
            .provider_collection_admission(&collect, completion)
            .unwrap()
        {
            ProviderCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
            _ => panic!("new collection expected"),
        };
        let receipt = f.store.execute_provider(verified).unwrap();
        assert_eq!(receipt.outcome["settled"], false);
        assert_eq!(
            f.store
                .entity("investigator_session:agent")
                .unwrap()
                .unwrap()
                .data["provider_receipt"],
            "fixture_received"
        );
        assert_held(&f);
        let after = f.store.info().unwrap();
        match f.store.provider_recovery_admission(&consume).unwrap() {
            ProviderRecoveryAdmission::Retained(duplicate) => assert_eq!(duplicate, receipt),
            _ => panic!("recovery must not manufacture another completion"),
        }
        assert_eq!(f.store.info().unwrap(), after);
        let mut changed = consume.clone();
        changed.command_id = "different-consumption".into();
        assert!(f.store.provider_recovery_admission(&changed).is_err());
        f.store.verify().unwrap();
    }
}

#[test]
fn fixed_bridge_result_cannot_choose_release_or_downgrade_profile() {
    for changed in ["release", "profile"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
        let (_, _, permit) = start_fixed(&mut f);
        let result = permit.invoke_provider(|invocation| {
            let mut report = fixture_report(&invocation, "anthropic_direct", "completed");
            if changed == "release" {
                report.adapter_release_sha256 = "f".repeat(64);
            } else {
                report.transport_profile = "inert_fixture_v1".into();
            }
            Ok(report)
        });
        assert!(result.is_err());
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
        assert_held(&f);
    }
}

#[test]
fn provider_recovery_does_not_upgrade_uncertain_collection_or_reissue_a_start() {
    use lab_store::provider_recovery::{collection_command, ProviderRecoveryAdmission};
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    let (consume, consumed, permit) = start_fixed(&mut f);
    let collection = collection_command(&consume, &consumed).unwrap();
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "uncertain"))
        })
        .unwrap();
    let proof = match f
        .store
        .provider_collection_admission(&collection, completion)
        .unwrap()
    {
        ProviderCollectionAdmission::Pending(snapshot) => snapshot.publish().unwrap(),
        _ => panic!("new collection expected"),
    };
    let receipt = f.store.execute_provider(proof).unwrap();
    let before = f.store.info().unwrap();
    match f.store.provider_recovery_admission(&consume).unwrap() {
        ProviderRecoveryAdmission::Retained(retained) => assert_eq!(retained, receipt),
        _ => panic!("prior uncertain observation must remain retained"),
    }
    match f.store.execution_admission(&consume).unwrap() {
        ExecutionAdmission::Retained(retained) => assert_eq!(retained, consumed),
        _ => panic!("consumed start cannot be reconstructed"),
    }
    assert_eq!(f.store.info().unwrap(), before);
    assert_held(&f);
}

#[test]
fn provider_recovery_rejects_missing_consumption_and_corrupt_original_inputs() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "bridge", "investigator");
    let absent = f.attempt_command("missing", "attempt.consume_start");
    assert!(f.store.provider_recovery_admission(&absent).is_err());
    let (consume, _, permit) = start_fixed(&mut f);
    drop(permit);
    let execution = f.store.entity("execution:e").unwrap().unwrap();
    let hash = execution.data["request_sha256"].as_str().unwrap();
    let path = f.store.artifacts().root().join(hash);
    std::fs::write(&path, b"corrupt generated request").unwrap();
    let before = f.store.info().unwrap();
    let recovery = match f.store.provider_recovery_admission(&consume).unwrap() {
        lab_store::provider_recovery::ProviderRecoveryAdmission::Pending(snapshot) => snapshot,
        _ => panic!("pending verification expected"),
    };
    assert!(recovery.verify().is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(std::fs::read(path).unwrap(), b"corrupt generated request");
    assert_held(&f);
}

#[test]
fn both_inert_routes_collect_private_full_bytes_once_without_delivery_or_cost_claim() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), route, "", "investigator");
        let permit = start(&mut f);
        let calls = std::sync::atomic::AtomicUsize::new(0);
        let completion = permit
            .invoke_provider(|invocation| {
                calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                Ok(fixture_report(&invocation, route, "completed"))
            })
            .unwrap();
        let collection_cmd = collection_command(&f);
        assert!(f.store.execute(&collection_cmd).is_err());
        let receipt = collect(&mut f, completion);
        assert_eq!(calls.load(std::sync::atomic::Ordering::SeqCst), 1);
        assert_eq!(receipt.outcome["settled"], false);
        assert_eq!(receipt.outcome["live_qualified"], false);
        assert_eq!(receipt.outcome["tools_authorized"], false);
        assert_eq!(receipt.outcome["continuation_authorized"], false);
        assert_eq!(receipt.outcome["payload_complete"], true);
        assert_held(&f);
        let session = f
            .store
            .entity("investigator_session:agent")
            .unwrap()
            .unwrap();
        assert_eq!(session.data["consumed_responses"], 1);
        assert_eq!(session.data["pending_request"], Value::Null);
        assert_eq!(session.data["response_state"], "response_collected");
        assert_eq!(
            f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
            Value::Null
        );
        let collection = f
            .store
            .entity("provider_collection:collection")
            .unwrap()
            .unwrap();
        assert_eq!(
            collection.data["binding"]["transport_profile"],
            "inert_fixture_v1"
        );
        assert_eq!(collection.data["binding"]["observed_tool_call_count"], 1);
        for item in collection.data["binding"]["artifacts"].as_array().unwrap() {
            let sha = item["artifact_sha256"].as_str().unwrap();
            assert!(f.store.artifacts().read(sha).is_err());
            assert!(f
                .store
                .entity(&format!("private_artifact:{sha}"))
                .unwrap()
                .is_some());
            let bytes =
                std::fs::read(dir.path().join("lab.db.provider-private").join(sha)).unwrap();
            assert_eq!(sagrada_lab::sha256(&bytes), sha);
        }
        assert_eq!(
            f.store
                .provider_collection_receipt(&collection_cmd)
                .unwrap()
                .unwrap(),
            receipt
        );
        let mut changed = collection_cmd.clone();
        changed.payload["collection_id"] = json!("another");
        assert!(f.store.provider_collection_receipt(&changed).is_err());
        let settle = command(
            &f.store,
            "settle",
            "execution.settle_local",
            json!({"execution_id":"e"}),
            &["execution:e", "budget:b"],
        );
        assert!(execution_proof(&f.store, &settle).is_err());
        f.store.verify().unwrap();
        let before = f.store.info().unwrap();
        drop(f);
        let store = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(store.info().unwrap(), before);
        assert_eq!(
            store
                .provider_collection_receipt(&collection_cmd)
                .unwrap()
                .unwrap(),
            receipt
        );
        assert_eq!(
            store
                .entity("provider_collection:collection")
                .unwrap()
                .unwrap(),
            collection
        );
    }
}

#[test]
fn refusal_incomplete_and_uncertain_remain_distinct_and_unknown_cost_is_held() {
    for outcome in ["refused", "incomplete", "uncertain"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
        let permit = start(&mut f);
        let completion = permit
            .invoke_provider(|invocation| {
                Ok(fixture_report(&invocation, "anthropic_direct", outcome))
            })
            .unwrap();
        let receipt = collect(&mut f, completion);
        assert_eq!(receipt.outcome["outcome"], outcome);
        assert_held(&f);
        let session = f
            .store
            .entity("investigator_session:agent")
            .unwrap()
            .unwrap();
        if outcome == "uncertain" {
            assert_eq!(session.data["consumed_responses"], 0);
            assert_eq!(session.data["pending_request"], "e");
            assert_eq!(session.data["response_state"], "uncertain");
            assert_eq!(
                f.store.entity("attempt:a").unwrap().unwrap().data["status"],
                "start_consumed"
            );
            assert_eq!(
                f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
                "a"
            );
        } else {
            assert_eq!(session.data["consumed_responses"], 1);
            assert_eq!(session.data["response_state"], "blocked");
            assert_eq!(session.data["pending_request"], Value::Null);
            assert_eq!(receipt.outcome["continuation_authorized"], false);
            assert_eq!(
                f.store.entity("worker:w").unwrap().unwrap().data["active_attempt_id"],
                Value::Null
            );
            assert_eq!(
                f.store.entity("attempt:a").unwrap().unwrap().data["status"],
                if outcome == "incomplete" {
                    "incomplete"
                } else {
                    "refused"
                }
            );
        }
        assert_eq!(receipt.outcome["payload_complete"], outcome == "refused");
        assert_eq!(
            f.store
                .entity("provider_collection:collection")
                .unwrap()
                .unwrap()
                .data["payload_complete"],
            outcome == "refused"
        );
        let before = f.store.info().unwrap();
        let recovery = command(
            &f.store,
            "recover-output-limit",
            "investigator.recover_output_limit",
            json!({
                "investigator_id":"agent", "source_collection_id":"collection",
                "prepared_turn_id":"replacement", "enrollment_sha256":"a".repeat(64),
                "max_output_tokens":4096
            }),
            &["investigator_session:agent", "provider_collection:collection",
                "execution:e", "attempt:a", "research_context:c",
                "investigator_prepared_turn:replacement"],
        );
        match f.store.investigator_tools_admission(&recovery) {
            Err(error) => assert!(error.to_string().contains("current owned incomplete Fable collection")),
            Ok(_) => panic!("recovery accepted a {outcome} fixture without a live incomplete response"),
        }
        assert!(f.store.execute(&recovery).is_err());
        assert_eq!(f.store.info().unwrap().head, before.head);
        assert_eq!(f.store.entity("investigator_session:agent").unwrap().unwrap(), session);
        assert!(f.store.entity("investigator_prepared_turn:replacement").unwrap().is_none());
        assert_held(&f);
        f.store.verify().unwrap();
    }
}

#[test]
fn already_returned_acknowledgement_collects_after_pause_and_source_revocation() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    ordinary(
        &mut f.store,
        "pause",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    grant(&mut f.store, "source", &f.source, false);
    let receipt = collect(&mut f, completion);
    assert_eq!(receipt.outcome["collected"], true);
    assert_held(&f);
    f.store.verify().unwrap();
}

#[test]
fn normalization_mismatch_keeps_raw_ack_private_and_leaves_consumed_obligation() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let raw_hash = sagrada_lab::sha256(include_bytes!("../fixtures/provider-v1/fable-raw.json"));
    assert!(permit
        .invoke_provider(|invocation| {
            let mut report = fixture_report(&invocation, "anthropic_direct", "completed");
            let mut normalized: Value = serde_json::from_slice(&report.normalized_report).unwrap();
            normalized["request_sha256"] = json!("0".repeat(64));
            report.normalized_report = serde_json::to_vec(&normalized).unwrap();
            Ok(report)
        })
        .is_err());
    assert!(dir
        .path()
        .join("lab.db.provider-private")
        .join(raw_hash)
        .is_file());
    assert_eq!(
        f.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "start_consumed"
    );
    assert!(f
        .store
        .entity("provider_collection:collection")
        .unwrap()
        .is_none());
    assert_held(&f);
}

#[test]
fn investigator_generic_callback_and_live_fixture_label_cannot_bypass_provider_boundary() {
    for bypass in ["generic", "live_label"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
        let permit = start(&mut f);
        if bypass == "generic" {
            let entered = std::sync::atomic::AtomicBool::new(false);
            assert!(permit
                .invoke(|_| {
                    entered.store(true, std::sync::atomic::Ordering::SeqCst);
                    Ok(())
                })
                .is_err());
            assert!(!entered.load(std::sync::atomic::Ordering::SeqCst));
        } else {
            assert!(permit
                .invoke_provider(|invocation| {
                    let mut report = fixture_report(&invocation, "anthropic_direct", "completed");
                    report.transport_profile = "live_v1".into();
                    Ok(report)
                })
                .is_err());
        }
        assert_held(&f);
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "start_consumed"
        );
    }
}

#[test]
fn private_response_hash_cannot_be_regranted_even_if_identical_bytes_are_uploaded_publicly() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    collect(&mut f, completion);
    let hash = f
        .store
        .artifacts()
        .put(include_bytes!("../fixtures/provider-v1/fable-raw.json"))
        .unwrap()
        .sha256;
    let grant = command(
        &f.store,
        "forbidden-grant",
        "science.grant",
        json!({"grant_id":"private","investigation_id":"i","artifact_sha256":hash,"active":true}),
        &["scientific_grant:private"],
    );
    let before = f.store.info().unwrap();
    assert!(
        matches!(
            f.store.scientific_admission(&grant),
            Err(LabError::Conflict(_))
        ),
        "known private classification rejects before reading public duplicate bytes"
    );
    assert!(f.store.require_public_artifact(&hash).is_err());
    assert_eq!(f.store.info().unwrap(), before);
}

#[test]
fn corrupt_private_custody_after_verification_prevents_publication_and_restart_never_repairs() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    let command = collection_command(&f);
    let snapshot = match f
        .store
        .provider_collection_admission(&command, completion)
        .unwrap()
    {
        ProviderCollectionAdmission::Pending(snapshot) => snapshot,
        _ => panic!("new collection expected"),
    };
    let raw_hash = sagrada_lab::sha256(include_bytes!("../fixtures/provider-v1/fable-raw.json"));
    let path = dir.path().join("lab.db.provider-private").join(&raw_hash);
    std::fs::write(&path, b"corrupt retained acknowledgement").unwrap();
    assert!(snapshot.publish().is_err());
    assert!(f
        .store
        .entity("provider_collection:collection")
        .unwrap()
        .is_none());
    assert_held(&f);
    // Uncommitted orphan corruption does not assert an accepted result. A
    // committed collection must be checked by startup against all private bytes.
    let second = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(second.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    collect(&mut f, completion);
    let path = second.path().join("lab.db.provider-private").join(raw_hash);
    std::fs::write(&path, b"corrupt accepted acknowledgement").unwrap();
    drop(f);
    assert!(Store::open(&second.path().join("lab.db"), GENERATION).is_err());
    assert_eq!(
        std::fs::read(path).unwrap(),
        b"corrupt accepted acknowledgement"
    );
}

#[test]
fn verified_public_grant_cannot_commit_after_same_bytes_become_provider_private() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let raw = include_bytes!("../fixtures/provider-v1/fable-raw.json");
    let digest = f.store.artifacts().put(raw).unwrap().sha256;
    f.store.require_public_artifact(&digest).unwrap();
    let prepared_grant = command(
        &f.store,
        "late-public-grant",
        "science.grant",
        json!({"grant_id":"late_public","investigation_id":"i","artifact_sha256":digest,"active":true}),
        &["scientific_grant:late_public"],
    );
    let grant_proof = match f.store.scientific_admission(&prepared_grant).unwrap() {
        ScientificAdmission::Pending(snapshot) => snapshot.verify().unwrap(),
        _ => panic!("new public grant expected before classification"),
    };
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    collect(&mut f, completion);
    let before = f.store.info().unwrap();
    assert!(f.store.require_public_artifact(&digest).is_err());
    assert!(f.store.execute_scientific(grant_proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f
        .store
        .entity("scientific_grant:late_public")
        .unwrap()
        .is_none());
    assert!(f.store.receipt("late-public-grant").unwrap().is_none());
    // Public byte custody by itself is not an access grant after classification.
    assert_eq!(f.store.artifacts().read(&digest).unwrap(), raw);
    f.store.verify().unwrap();
}

#[test]
fn prepared_and_retained_context_access_are_rechecked_after_private_classification() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let permit = start(&mut f);
    let digest = f
        .store
        .artifacts()
        .put(include_bytes!("../fixtures/provider-v1/fable-raw.json"))
        .unwrap()
        .sha256;
    grant(&mut f.store, "public_response", &digest, true);
    let context_command = |store: &Store, id: &str| {
        command(
            store,
            &format!("retain-{id}"),
            "context.retain",
            json!({"context_id":id,"investigation_id":"i","message_ids":["m"],
                "inventory_grant_ids":["public_response"],"include_scientific_head":false,
                "route":"anthropic_direct","max_output_tokens":128,"max_source_bytes":1048576,
                "ordered_ids":["grant:public_response"],"pinned_ids":[],"excluded_ids":[]}),
            &[
                &format!("research_context:{id}"),
                "message:m",
                "scientific_grant:public_response",
            ],
        )
    };
    let earlier = context_command(&f.store, "public_before");
    let proof = match f.store.context_admission(&earlier).unwrap() {
        ContextAdmission::Pending(snapshot) => snapshot.compile().unwrap(),
        _ => panic!("new context expected"),
    };
    f.store.execute_context(proof).unwrap();
    let visible_before = f
        .store
        .context_view("public_before")
        .unwrap()
        .read()
        .unwrap();
    f.store
        .recheck_context_view(&visible_before.entity)
        .unwrap();
    let later = context_command(&f.store, "private_after");
    let pending = match f.store.context_admission(&later).unwrap() {
        ContextAdmission::Pending(snapshot) => snapshot.compile().unwrap(),
        _ => panic!("new context expected"),
    };
    let completion = permit
        .invoke_provider(|invocation| {
            Ok(fixture_report(&invocation, "anthropic_direct", "completed"))
        })
        .unwrap();
    collect(&mut f, completion);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_context(pending).is_err());
    assert!(f.store.context_view("public_before").is_err());
    assert!(f
        .store
        .recheck_context_view(&visible_before.entity)
        .is_err());
    assert!(f.store.require_public_artifact(&digest).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f
        .store
        .entity("research_context:private_after")
        .unwrap()
        .is_none());
    // Historical context metadata remains; later classification does not erase it.
    assert_eq!(
        f.store
            .entity("research_context:public_before")
            .unwrap()
            .unwrap(),
        visible_before.entity
    );
    f.store.verify().unwrap();
}

// These new cases use the genuine consumed Store fixture boundary. They do not
// claim a live provider response, numerical experiment or complete alpha loop.
fn read_tool_report(invocation: &ProviderInvocation, route: &str) -> ProviderReport {
    let (model, _) = lab_core::investigator::route_identity(route).unwrap();
    let continuation = if route == "anthropic_direct" {
        json!({"role":"assistant","content":[{"type":"thinking","thinking":"Generated private fixture reasoning.","signature":"fixture-signature"},
            {"type":"tool_use","id":"call-one","name":"evidence_lookup","input":{"grant_id":"source"}}]})
    } else {
        json!({"role":"assistant","content":null,"reasoning":"Generated private fixture reasoning.",
            "tool_calls":[{"id":"call-one","type":"function","function":{"name":"evidence_lookup","arguments":"{\"grant_id\":\"source\"}"}}]})
    };
    let continuation = serde_json::to_vec(&continuation).unwrap();
    let raw = serde_json::to_vec(
        &json!({"fixture":true,"model":model,"response":"owned read-tool fixture"}),
    )
    .unwrap();
    let report = json!({"schema_version":1,"request_sha256":sagrada_lab::sha256(&invocation.request_bytes),"response_sha256":sagrada_lab::sha256(&raw),
        "response_status":200,"route":route,"requested_model":model,"returned_model":model,"provider_request_id":"generated-read-tool-fixture",
        "finish_reason":if route=="anthropic_direct" {"tool_use"}else{"tool_calls"},"outcome":"completed","text":"","tool_calls":[{"id":"call-one","name":"evidence_lookup","arguments":{"grant_id":"source"}}],
        "usage":{},"error_code":null,"continuation_sha256":sagrada_lab::sha256(&continuation)});
    ProviderReport {
        account_reference: None,
        transport: TransportAcknowledgement {
            status: 200,
            headers: BTreeMap::new(),
            body: raw,
        },
        normalized_report: serde_json::to_vec(&report).unwrap(),
        private_continuation: Some(continuation),
        adapter_release_sha256: sagrada_lab::sha256(b"generated-read-tool-fixture"),
        transport_profile: "inert_fixture_v1".into(),
    }
}
fn tool_proof(
    store: &Store,
    command: &Envelope,
) -> Result<lab_store::investigator_tools::VerifiedToolCommand, LabError> {
    match store.investigator_tools_admission(command)? {
        lab_store::investigator_tools::ToolAdmission::Pending(snapshot) => snapshot.verify(),
        _ => panic!("new owned tool proof expected"),
    }
}
fn open_tools(f: &Fixture) -> Envelope {
    let batch = lab_core::investigator_tools::batch_id("collection");
    command(
        &f.store,
        "open-tools",
        "investigator.tools_open",
        json!({"investigator_id":"agent","source_collection_id":"collection"}),
        &[
            "investigator_session:agent",
            &format!("investigator_tool_batch:{batch}"),
        ],
    )
}
fn resolve_tool(f: &Fixture) -> Envelope {
    let batch = lab_core::investigator_tools::batch_id("collection");
    let result = lab_core::investigator_tools::result_id(&batch, 0);
    command(
        &f.store,
        "resolve-tool",
        "investigator.tool_resolve",
        json!({"batch_id":batch,"call_index":0}),
        &[
            "investigator_session:agent",
            &format!("investigator_tool_result:{result}"),
        ],
    )
}
fn next_turn(f: &Fixture) -> Envelope {
    command(
        &f.store,
        "prepare-turn",
        "investigator.prepare_next",
        json!({"investigator_id":"agent","batch_id":lab_core::investigator_tools::batch_id("collection"),"prepared_turn_id":"turn-one"}),
        &[
            "investigator_session:agent",
            "investigator_prepared_turn:turn-one",
        ],
    )
}
#[test]
fn owned_read_tool_complete_result_and_private_next_request_both_families() {
    owned_next_flow(false);
}
#[cfg(feature = "activation-test-fixtures")]
#[test]
fn owned_fable_continuation_uses_real_prepared_store_source_and_start() {
    owned_next_flow(true);
}
fn owned_next_flow(fable: bool) {
    let routes = if fable {
        vec!["anthropic_direct"]
    } else {
        vec!["anthropic_direct", "openrouter_inferencenet"]
    };
    for route in routes {
        let temp = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(
            temp.path(),
            route,
            if fable { "forecast_tools" } else { "tools" },
            "investigator",
        );
        let completion = start(&mut f)
            .invoke_provider(|i| Ok(read_tool_report(&i, route)))
            .unwrap();
        collect(&mut f, completion);
        let open = open_tools(&f);
        let proof = tool_proof(&f.store, &open).unwrap();
        f.store.execute_investigator_tools(proof).unwrap();
        let resolve = resolve_tool(&f);
        let proof = tool_proof(&f.store, &resolve).unwrap();
        let receipt = f.store.execute_investigator_tools(proof).unwrap();
        match f.store.investigator_tools_admission(&resolve).unwrap() {
            lab_store::investigator_tools::ToolAdmission::Retained(r) => assert_eq!(r, receipt),
            _ => panic!("duplicate result must replay"),
        };
        let prepare = next_turn(&f);
        let proof = tool_proof(&f.store, &prepare).unwrap();
        let next = f.store.execute_investigator_tools(proof).unwrap();
        let request = next.outcome["request_sha256"].as_str().unwrap();
        assert!(f.store.require_public_artifact(request).is_err());
        assert!(f.store.artifacts().read(request).is_err());
        let private_grant = command(
            &f.store,
            "deny-private-request-grant",
            "science.grant",
            json!({"grant_id":"forbidden-private","investigation_id":"i","artifact_sha256":request,"active":true}),
            &["scientific_grant:forbidden-private"],
        );
        let before_private_grant = f.store.info().unwrap();
        assert!(
            matches!(
                f.store.scientific_admission(&private_grant),
                Err(LabError::Conflict(_))
            ),
            "known private-only digest must conflict before trying nonexistent public custody"
        );
        assert_eq!(f.store.info().unwrap(), before_private_grant);

        let mapping = f
            .store
            .entity(&format!("investigator_private_request:{request}"))
            .unwrap()
            .unwrap();
        assert_eq!(mapping.data["investigator_id"], "agent");
        let manifest = f
            .store
            .artifacts()
            .read(next.outcome["manifest_sha256"].as_str().unwrap())
            .unwrap();
        let manifest: Value = serde_json::from_slice(&manifest).unwrap();
        assert_eq!(manifest["occurrences"][0]["call_id"], "call-one");
        assert_eq!(manifest["occurrences"][0]["status"], "completed");
        assert!(!serde_json::to_string(&manifest)
            .unwrap()
            .contains("private fixture reasoning"));
        assert_eq!(
            f.store
                .entity("investigator_session:agent")
                .unwrap()
                .unwrap()
                .data["consumed_responses"],
            1
        );
        // The next provider request is admitted from private owned custody,
        // without a public grant for continuation bytes.
        let private_request = next.outcome["request_sha256"].as_str().unwrap().to_owned();
        #[cfg(feature = "activation-test-fixtures")]
        if fable {
            let initial = f.store.entity("research_context:c").unwrap().unwrap().data
                ["request_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            let selection = lab_core::reserved_paid::Selection::OwnedProvider {
                capability_id: "provider".into(),
                target_enrollment_sha256: "a".repeat(64),
                adapter_release_sha256: "b".repeat(64),
                maximum_output_tokens: 256,
                investigator_id: "agent".into(),
                context_id: "c".into(),
                initial_request_sha256: initial.clone(),
                maximum_turns: 3,
            };
            let before = f.store.info().unwrap();
            f.store
                .check_fable_paid_selection_fixture(&selection, "i", &private_request, true)
                .unwrap();
            assert!(f
                .store
                .check_fable_paid_selection_fixture(&selection, "other", &private_request, true)
                .is_err());
            assert!(f
                .store
                .check_fable_paid_selection_fixture(&selection, "i", &initial, true)
                .is_err());
            assert_eq!(f.store.info().unwrap(), before);
        }
        let old_execution = f.store.entity("execution:e").unwrap().unwrap();
        let instrument = old_execution.data["instrument_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        let (model, format) = lab_core::investigator::route_identity(route).unwrap();
        let spec = retained_json(
            &f.store,
            &json!({"schema_version":1,"kind":"investigator_provider_v1","route":route,"model":model,"continuation_format":format,"request_sha256":private_request}),
        );
        grant(&mut f.store, "spec-next", &spec, true);
        let scope = retained_json(
            &f.store,
            &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b",
            "entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":private_request,
                "resource_class":"investigator","maximum_reservation_nano_usd":100,"grant_ids":["spec-next","instrument","source"]}]}),
        );
        let admit = command(
            &f.store,
            "scope-next",
            "execution.scope_admit",
            json!({"scope_id":"scope-next","investigation_id":"i","scope_sha256":scope}),
            &[
                "execution_scope:scope-next",
                "investigation:i",
                "budget:b",
                "scientific_grant:spec-next",
                "scientific_grant:instrument",
                "scientific_grant:source",
            ],
        );
        execute(&mut f.store, &admit);
        let submit = command(
            &f.store,
            "submit-next",
            "execution.submit",
            json!({"execution_id":"e-next","attempt_id":"a-next","scope_id":"scope-next",
            "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":private_request,"resource_class":"investigator","reservation_nano_usd":100,"replication_of":null}),
            &[
                "execution_scope:scope-next",
                "budget:b",
                "execution:e-next",
                "attempt:a-next",
                "scientific_grant:spec-next",
                "scientific_grant:instrument",
                "scientific_grant:source",
            ],
        );
        execute(&mut f.store, &submit);
        let bind = command(
            &f.store,
            "bind-next",
            "investigator.bind_request",
            json!({"investigator_id":"agent","execution_id":"e-next","attempt_id":"a-next","prepared_turn_id":"turn-one"}),
            &[
                "investigator_session:agent",
                "investigator_request:e-next",
                "research_context:c",
                "investigator_prepared_turn:turn-one",
                "execution:e-next",
                "attempt:a-next",
                "scientific_grant:source",
                "scientific_grant:spec-next",
                "scientific_grant:instrument",
            ],
        );
        let p = investigator_proof(&f.store, &bind).unwrap();
        f.store.execute_investigator(p).unwrap();
        let claim = command(
            &f.store,
            "claim-next",
            "attempt.claim",
            json!({"attempt_id":"a-next","worker_id":"w"}),
            &["attempt:a-next"],
        );
        execute(&mut f.store, &claim);
        let consume = command(
            &f.store,
            "consume-next",
            "attempt.consume_start",
            json!({"attempt_id":"a-next","worker_id":"w"}),
            &["attempt:a-next"],
        );
        #[cfg(feature = "activation-test-fixtures")]
        if fable {
            let initial = f.store.entity("research_context:c").unwrap().unwrap().data
                ["request_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            f.store
                .check_fable_owned_request_fixture(
                    &consume,
                    "agent",
                    "c",
                    &initial,
                    3,
                    4 * 1024 * 1024,
                    256,
                )
                .unwrap();
            assert!(f
                .store
                .check_fable_owned_request_fixture(
                    &consume,
                    "other",
                    "c",
                    &initial,
                    3,
                    4 * 1024 * 1024,
                    256
                )
                .is_err());
            assert!(f
                .store
                .check_fable_owned_request_fixture(
                    &consume,
                    "agent",
                    "c",
                    &"f".repeat(64),
                    3,
                    4 * 1024 * 1024,
                    256
                )
                .is_err());
        }
        let proof = execution_proof(&f.store, &consume).unwrap();
        let permit = match f.store.consume_start(proof).unwrap() {
            StartAdmission::Fresh { permit, .. } => permit,
            _ => panic!("fresh next turn required"),
        };
        let completion = permit
            .invoke_provider(|invocation| {
                assert_eq!(
                    sagrada_lab::sha256(&invocation.request_bytes),
                    private_request
                );
                let request: Value = serde_json::from_slice(&invocation.request_bytes).unwrap();
                let last = request["messages"].as_array().unwrap().last().unwrap();
                let full = if route == "anthropic_direct" {
                    last["content"][0]["content"].as_str().unwrap()
                } else {
                    last["content"].as_str().unwrap()
                };
                let body: Value = serde_json::from_str(full).unwrap();
                assert_eq!(
                    body["content"]["body"]["content"],
                    "Generated evidence for ownership tests; no capability claim."
                );
                Ok(read_tool_report(&invocation, route))
            })
            .unwrap();
        let collect_next = command(
            &f.store,
            "collect-next",
            "attempt.collect_provider",
            json!({"attempt_id":"a-next","collection_id":"collection-next"}),
            &[
                "attempt:a-next",
                "investigator_session:agent",
                "investigator_request:e-next",
                "provider_collection:collection-next",
            ],
        );
        let proof = match f
            .store
            .provider_collection_admission(&collect_next, completion)
            .unwrap()
        {
            ProviderCollectionAdmission::Pending(s) => s.publish().unwrap(),
            _ => panic!("new collection"),
        };
        f.store.execute_provider(proof).unwrap();
        assert_eq!(
            f.store
                .entity("investigator_session:agent")
                .unwrap()
                .unwrap()
                .data["consumed_responses"],
            2
        );
        #[cfg(feature = "activation-test-fixtures")]
        if fable {
            let initial = f.store.entity("research_context:c").unwrap().unwrap().data
                ["request_sha256"]
                .as_str()
                .unwrap()
                .to_owned();
            assert!(f
                .store
                .check_fable_owned_request_fixture(
                    &consume,
                    "agent",
                    "c",
                    &initial,
                    3,
                    4 * 1024 * 1024,
                    256
                )
                .is_err());
        }
        let before = f.store.info().unwrap();
        drop(f);
        let restored = Store::open(&temp.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(restored.info().unwrap(), before);
        assert_eq!(restored.receipt("prepare-turn").unwrap().unwrap(), next);
        assert_eq!(restored.info().unwrap(), before);
    }
}
#[test]
fn tool_result_permission_is_rechecked_after_outside_writer_verification() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(temp.path(), "anthropic_direct", "tools", "investigator");
    let completion = start(&mut f)
        .invoke_provider(|i| Ok(read_tool_report(&i, "anthropic_direct")))
        .unwrap();
    collect(&mut f, completion);
    let cmd = open_tools(&f);
    let p = tool_proof(&f.store, &cmd).unwrap();
    f.store.execute_investigator_tools(p).unwrap();
    let cmd = resolve_tool(&f);
    let p = tool_proof(&f.store, &cmd).unwrap();
    grant(&mut f.store, "source", &f.source, false);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_investigator_tools(p).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.receipt("resolve-tool").unwrap().is_none());
}
#[test]
fn no_tools_advertised_cannot_promote_observed_calls_to_owned_tools() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(temp.path(), "anthropic_direct", "", "investigator");
    let completion = start(&mut f)
        .invoke_provider(|i| Ok(read_tool_report(&i, "anthropic_direct")))
        .unwrap();
    collect(&mut f, completion);
    let before = f.store.info().unwrap();
    assert!(tool_proof(&f.store, &open_tools(&f)).is_err());
    assert_eq!(f.store.info().unwrap(), before);
}
#[test]
fn final_allowed_response_can_resolve_read_tools_but_cannot_prepare_another_send() {
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(temp.path(), "anthropic_direct", "tools", "investigator");
    let mut open = f.open_command();
    open.payload["allowance"] = json!(1);
    let proof = investigator_proof(&f.store, &open).unwrap();
    f.store.execute_investigator(proof).unwrap();
    f.bind();
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let consume = f.attempt_command("consume", "attempt.consume_start");
    let p = execution_proof(&f.store, &consume).unwrap();
    let permit = match f.store.consume_start(p).unwrap() {
        StartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("fresh expected"),
    };
    let completion = permit
        .invoke_provider(|i| Ok(read_tool_report(&i, "anthropic_direct")))
        .unwrap();
    collect(&mut f, completion);
    let cmd = open_tools(&f);
    let p = tool_proof(&f.store, &cmd).unwrap();
    f.store.execute_investigator_tools(p).unwrap();
    let cmd = resolve_tool(&f);
    let p = tool_proof(&f.store, &cmd).unwrap();
    f.store.execute_investigator_tools(p).unwrap();
    assert!(tool_proof(&f.store, &next_turn(&f)).is_err());
}

#[test]
fn immutable_source_and_changed_grant_epoch_reject_tool_open_and_prepared_next_turn() {
    for stage in ["before_tool_open", "after_prepare_verification"] {
        let temp = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(temp.path(), "anthropic_direct", "tools", "investigator");
        let completion = start(&mut f)
            .invoke_provider(|i| Ok(read_tool_report(&i, "anthropic_direct")))
            .unwrap();
        collect(&mut f, completion);
        let prepared = if stage == "after_prepare_verification" {
            let cmd = open_tools(&f);
            let proof = tool_proof(&f.store, &cmd).unwrap();
            f.store.execute_investigator_tools(proof).unwrap();
            let cmd = resolve_tool(&f);
            let proof = tool_proof(&f.store, &cmd).unwrap();
            f.store.execute_investigator_tools(proof).unwrap();
            Some(tool_proof(&f.store, &next_turn(&f)).unwrap())
        } else {
            None
        };
        let changed = f
            .store
            .artifacts()
            .put(b"Different admitted evidence; original exposure cannot silently change.")
            .unwrap();
        let rebind = command(
            &f.store,
            "rebind-source",
            "science.grant",
            json!({"grant_id":"source","investigation_id":"i","artifact_sha256":changed.sha256,"active":true}),
            &["scientific_grant:source"],
        );
        let before_rebind = f.store.info().unwrap();
        let rejected = match f.store.scientific_admission(&rebind) {
            Err(_) => true,
            Ok(ScientificAdmission::Pending(snapshot)) => match snapshot.verify() {
                Err(_) => true,
                Ok(proof) => f.store.execute_scientific(proof).is_err(),
            },
            Ok(ScientificAdmission::Retained(_)) => false,
        };
        assert!(
            rejected,
            "one grant ID cannot be rebound to another artifact"
        );
        assert_eq!(f.store.info().unwrap(), before_rebind);
        grant(&mut f.store, "source", &f.source, false);
        science(
            &mut f.store,
            "regrant-source",
            "science.grant",
            json!({"grant_id":"source","investigation_id":"i","artifact_sha256":f.source,"active":true}),
            &["scientific_grant:source"],
        );
        let before = f.store.info().unwrap();
        if let Some(proof) = prepared {
            assert!(f.store.execute_investigator_tools(proof).is_err());
        } else {
            assert!(tool_proof(&f.store, &open_tools(&f)).is_err());
        }
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f
            .store
            .entity("investigator_prepared_turn:turn-one")
            .unwrap()
            .is_none());
    }
}

#[test]
fn owned_local_classification_after_context_prepare_blocks_disclosure_not_numerical_custody() {
    use lab_store::local::{LocalCollectionAdmission, LocalReport, OwnedOutput};
    let temp = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(temp.path(), "anthropic_direct", "tools", "investigator");
    let context = command(
        &f.store,
        "late-context",
        "context.retain",
        json!({"context_id":"late","investigation_id":"i","message_ids":["m"],
        "inventory_grant_ids":["source"],"include_scientific_head":false,"route":"anthropic_direct","max_output_tokens":256,"max_source_bytes":1048576,
        "ordered_ids":["grant:source"],"pinned_ids":[],"excluded_ids":[]}),
        &[
            "research_context:late",
            "message:m",
            "scientific_grant:source",
        ],
    );
    let prepared = match f.store.context_admission(&context).unwrap() {
        ContextAdmission::Pending(s) => s.compile().unwrap(),
        _ => panic!("fresh context"),
    };
    let source_bytes = f.store.artifacts().read(&f.source).unwrap();
    let spec = retained_json(
        &f.store,
        &json!({"kind":"generated_custody_classification_test"}),
    );
    let request = retained_json(&f.store, &json!({"kind":"return_generated_opaque_bytes"}));
    let instrument = retained_json(
        &f.store,
        &json!({"schema_version":1,"profile":"local_owned_outputs_v1","outputs":[{"slot":"checkpoint_0","maximum_bytes":1024,"required_on_success":true}]}),
    );
    for (id, hash) in [
        ("cpu-spec", &spec),
        ("cpu-instrument", &instrument),
        ("cpu-request", &request),
    ] {
        grant(&mut f.store, id, hash, true);
    }
    let scope = retained_json(
        &f.store,
        &json!({"schema_version":1,"investigation_id":"i","plan_sha256":PLAN,"budget_id":"b","entries":[{
        "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":0,
        "grant_ids":["cpu-spec","cpu-instrument","cpu-request"]}]}),
    );
    let admit = command(
        &f.store,
        "cpu-scope",
        "execution.scope_admit",
        json!({"scope_id":"cpu-scope","investigation_id":"i","scope_sha256":scope}),
        &[
            "execution_scope:cpu-scope",
            "investigation:i",
            "budget:b",
            "scientific_grant:cpu-spec",
            "scientific_grant:cpu-instrument",
            "scientific_grant:cpu-request",
        ],
    );
    execute(&mut f.store, &admit);
    let submit = command(
        &f.store,
        "cpu-submit",
        "execution.submit",
        json!({"execution_id":"cpu-e","attempt_id":"cpu-a","scope_id":"cpu-scope",
        "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":0,"replication_of":null}),
        &[
            "execution_scope:cpu-scope",
            "budget:b",
            "execution:cpu-e",
            "attempt:cpu-a",
            "scientific_grant:cpu-spec",
            "scientific_grant:cpu-instrument",
            "scientific_grant:cpu-request",
        ],
    );
    execute(&mut f.store, &submit);
    let claim = command(
        &f.store,
        "cpu-claim",
        "attempt.claim",
        json!({"attempt_id":"cpu-a","worker_id":"cpu-w"}),
        &["attempt:cpu-a"],
    );
    execute(&mut f.store, &claim);
    let consume = command(
        &f.store,
        "cpu-consume",
        "attempt.consume_start",
        json!({"attempt_id":"cpu-a","worker_id":"cpu-w"}),
        &["attempt:cpu-a"],
    );
    let proof = execution_proof(&f.store, &consume).unwrap();
    let permit = match f.store.consume_start(proof).unwrap() {
        StartAdmission::Fresh { permit, .. } => permit,
        _ => panic!("fresh local start"),
    };
    // This is an actual owned local completion using generated opaque bytes,
    // not a real numerical checkpoint or a forged restriction marker.
    let completion = permit
        .invoke_local(|_| {
            Ok(LocalReport {
                outcome: lab_core::execution::LocalOutcome::Completed,
                outputs: vec![OwnedOutput {
                    slot: "checkpoint_0".into(),
                    bytes: source_bytes.clone(),
                }],
                diagnostic_code: Some("generated_classification_fixture".into()),
            })
        })
        .unwrap();
    let collect = command(
        &f.store,
        "cpu-collect",
        "attempt.collect_local",
        json!({"attempt_id":"cpu-a","collection_id":"cpu-c"}),
        &["attempt:cpu-a", "local_collection:cpu-c"],
    );
    let proof = match f
        .store
        .local_collection_admission(&collect, completion)
        .unwrap()
    {
        LocalCollectionAdmission::Pending(s) => s.publish().unwrap(),
        _ => panic!("fresh local collection"),
    };
    f.store.execute_execution(proof).unwrap();
    assert!(f
        .store
        .entity(&format!("provider_restricted_artifact:{}", f.source))
        .unwrap()
        .is_some());
    let before = f.store.info().unwrap();
    assert!(f.store.execute_context(prepared).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f.store.entity("research_context:late").unwrap().is_none());
    assert_eq!(f.store.artifacts().read(&f.source).unwrap(), source_bytes);
    assert!(f.store.require_public_artifact(&f.source).is_ok());
}
