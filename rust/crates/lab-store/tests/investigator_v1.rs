//! Real custody and Rust ownership transitions over disposable stores. No
//! provider callback, credential, transport, or fabricated response is used.
use lab_core::{Envelope, LabError};
use lab_store::{
    context::ContextAdmission,
    execution::{ExecutionAdmission, StartAdmission, VerifiedExecutionCommand},
    investigator::{InvestigatorAdmission, VerifiedInvestigatorCommand},
    scientific::ScientificAdmission,
    Receipt, Store,
};
use serde_json::{json, Value};
use std::path::Path;

const GENERATION: &str = "investigator-store-tests";
const PLAN: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const HISTORY: &[u8] = include_bytes!("../../sagrada-lab/fixtures/empty-history.json");
const CHANGE: &[u8] = include_bytes!("../../sagrada-lab/fixtures/assert-request.json");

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
    spec: String,
    instrument: String,
    request: String,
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
        let context = command(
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
            "" | "omit_source" => {}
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
        Self {
            store,
            source,
            spec,
            instrument,
            request,
        }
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
    fn advance_science(&mut self) {
        let request = self.store.artifacts().put(CHANGE).unwrap();
        grant(&mut self.store, "change", &request.sha256, true);
        science(
            &mut self.store,
            "admit-change",
            "science.admit",
            json!({"preparation_id":"p","investigation_id":"i","request_sha256":request.sha256,"grant_ids":["change"]}),
            &[
                "scientific_preparation:p",
                "scientific_head:i",
                "scientific_grant:change",
            ],
        );
        let native_request = sagrada_lab::decode_request(CHANGE).unwrap();
        let change = sagrada_lab::evaluate_change(HISTORY, &native_request).unwrap();
        let artifact = self
            .store
            .artifacts()
            .put(&sagrada_lab::encode_change(&change).unwrap())
            .unwrap();
        science(
            &mut self.store,
            "activate-change",
            "science.activate",
            json!({"preparation_id":"p","candidate_sha256":artifact.sha256}),
            &["scientific_preparation:p"],
        );
    }
}

#[test]
fn both_routes_own_exact_requests_without_claiming_delivery_and_replay_original_receipts() {
    for route in ["anthropic_direct", "openrouter_inferencenet"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), route, "", "investigator");
        let open = f.open_command();
        let token = investigator_proof(&f.store, &open).unwrap();
        ordinary(
            &mut f.store,
            "later",
            "message.append",
            json!({"session_id":"s","message_id":"later","content":"A later unrelated question."}),
            &[],
        );
        let message = f.store.entity("message:later").unwrap();
        let opened = f.store.execute_investigator(token).unwrap();
        let execution = f.store.entity("execution:e").unwrap();
        let budget = f.store.entity("budget:b").unwrap();
        let bind = f.bind_command();
        let bound = f.bind();
        assert_eq!(f.store.entity("execution:e").unwrap(), execution);
        assert_eq!(f.store.entity("budget:b").unwrap(), budget);
        assert_eq!(f.store.entity("message:later").unwrap(), message);
        let session = f
            .store
            .entity("investigator_session:agent")
            .unwrap()
            .unwrap();
        assert_eq!(session.data["route"], route);
        assert_eq!(session.data["pending_request"], "e");
        assert_eq!(session.data["consumed_responses"], 0);
        assert_eq!(session.data["provider_receipt"], "not_received");
        assert_eq!(bound.outcome["dispatch_authorized"], false);
        assert_eq!(bound.outcome["delivery"], "not_attempted");
        let request = f.store.entity("investigator_request:e").unwrap().unwrap();
        assert_eq!(request.data["request_sha256"], f.request);
        assert_eq!(request.data["specification_sha256"], f.spec);
        assert_eq!(request.data["instrument_sha256"], f.instrument);
        assert_eq!(request.data["investigator_version"], 1);
        for (command, receipt) in [(&open, &opened), (&bind, &bound)] {
            match f.store.investigator_admission(command).unwrap() {
                InvestigatorAdmission::Retained(old) => assert_eq!(old, *receipt),
                _ => panic!("retained command must not reverify or rebind"),
            }
        }
        f.store.verify().unwrap();
        let before = f.store.info().unwrap();
        drop(f);
        let restored = Store::open(&dir.path().join("lab.db"), GENERATION).unwrap();
        assert_eq!(restored.info().unwrap(), before);
        assert_eq!(restored.receipt("bind").unwrap().unwrap(), bound);
        assert_eq!(
            restored.entity("investigator_request:e").unwrap().unwrap(),
            request
        );
    }
}

#[test]
fn open_verification_does_not_survive_source_revocation_or_generic_bypass() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let command = f.open_command();
    let proof = investigator_proof(&f.store, &command).unwrap();
    assert!(f.store.execute(&command).is_err());
    grant(&mut f.store, "source", &f.source, false);
    let before = f.store.info().unwrap();
    assert!(f.store.execute_investigator(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert!(f
        .store
        .entity("investigator_session:agent")
        .unwrap()
        .is_none());
    assert!(f.store.receipt("open").unwrap().is_none());
}

#[test]
fn bind_verification_rechecks_all_execution_grants_and_preserves_holds() {
    for grant_id in ["source", "spec", "instrument", "request"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
        f.open();
        let command = f.bind_command();
        let proof = investigator_proof(&f.store, &command).unwrap();
        let hash = f
            .store
            .entity(&format!("scientific_grant:{grant_id}"))
            .unwrap()
            .unwrap()
            .data["artifact_sha256"]
            .as_str()
            .unwrap()
            .to_owned();
        grant(&mut f.store, grant_id, &hash, false);
        let before = f.store.info().unwrap();
        let execution = f.store.entity("execution:e").unwrap();
        let budget = f.store.entity("budget:b").unwrap();
        assert!(f.store.execute_investigator(proof).is_err());
        assert_eq!(f.store.info().unwrap(), before);
        assert_eq!(f.store.entity("execution:e").unwrap(), execution);
        assert_eq!(f.store.entity("budget:b").unwrap(), budget);
        assert!(f.store.entity("investigator_request:e").unwrap().is_none());
    }
}

#[test]
fn mismatched_exact_specification_instrument_and_context_grant_closure_cannot_bind() {
    for defect in [
        "spec_model",
        "spec_occurrence",
        "instrument_extra",
        "instrument_route",
        "omit_source",
    ] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(
            dir.path(),
            "openrouter_inferencenet",
            defect,
            "investigator",
        );
        f.open();
        let before = f.store.info().unwrap();
        assert!(
            investigator_proof(&f.store, &f.bind_command()).is_err(),
            "{defect}"
        );
        assert_eq!(f.store.info().unwrap(), before);
        assert!(f.store.entity("investigator_request:e").unwrap().is_none());
        assert_eq!(
            f.store.entity("attempt:a").unwrap().unwrap().data["status"],
            "queued"
        );
    }
}

#[test]
fn stale_scientific_head_blocks_verified_bind_without_recompiling_original_context() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    f.open();
    let command = f.bind_command();
    let proof = investigator_proof(&f.store, &command).unwrap();
    let original = f.store.context_view("c").unwrap().read().unwrap();
    f.advance_science();
    let before = f.store.info().unwrap();
    assert!(f.store.execute_investigator(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(
        f.store
            .context_view("c")
            .unwrap()
            .read()
            .unwrap()
            .request_bytes,
        original.request_bytes
    );
    assert!(f.store.entity("investigator_request:e").unwrap().is_none());
}

#[test]
fn unowned_investigator_claim_and_consume_are_denied_but_cpu_control_is_unchanged() {
    for resource in ["investigator", "cpu"] {
        let dir = tempfile::tempdir().unwrap();
        let mut f = Fixture::new(dir.path(), "anthropic_direct", "", resource);
        let claim = f.attempt_command("claim", "attempt.claim");
        let before = f.store.info().unwrap();
        if resource == "investigator" {
            assert!(execution_proof(&f.store, &claim).is_err());
            let consume = f.attempt_command("consume", "attempt.consume_start");
            assert!(execution_proof(&f.store, &consume).is_err());
            assert_eq!(f.store.info().unwrap(), before);
            assert_eq!(
                f.store.entity("attempt:a").unwrap().unwrap().data["status"],
                "queued"
            );
        } else {
            execute(&mut f.store, &claim);
            let consume = f.attempt_command("consume", "attempt.consume_start");
            let proof = execution_proof(&f.store, &consume).unwrap();
            match f.store.consume_start(proof).unwrap() {
                StartAdmission::Fresh { permit, .. } => drop(permit),
                _ => panic!("fresh CPU start still supported"),
            }
            assert_eq!(
                f.store.entity("attempt:a").unwrap().unwrap().data["status"],
                "start_consumed"
            );
            assert!(f
                .store
                .entity("investigator_session:agent")
                .unwrap()
                .is_none());
        }
    }
}

#[test]
fn bound_request_claims_once_and_scientific_revision_fences_preverified_consume() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    f.open();
    f.bind();
    let claim = f.attempt_command("claim", "attempt.claim");
    execute(&mut f.store, &claim);
    let consume = f.attempt_command("consume", "attempt.consume_start");
    let proof = execution_proof(&f.store, &consume).unwrap();
    f.advance_science();
    let before = f.store.info().unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    assert!(f.store.consume_start(proof).is_err());
    assert_eq!(f.store.info().unwrap(), before);
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    assert_eq!(
        f.store.entity("attempt:a").unwrap().unwrap().data["status"],
        "dispatching"
    );
    assert!(f.store.receipt("consume").unwrap().is_none());
}

#[test]
fn corrupt_retained_request_cannot_open_and_restart_does_not_repair_it() {
    let dir = tempfile::tempdir().unwrap();
    let f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    let request_path = f.store.artifacts().root().join(&f.request);
    std::fs::write(&request_path, b"corrupt owned request").unwrap();
    assert!(investigator_proof(&f.store, &f.open_command()).is_err());
    drop(f);
    assert!(Store::open(&dir.path().join("lab.db"), GENERATION).is_err());
    assert_eq!(
        std::fs::read(&request_path).unwrap(),
        b"corrupt owned request"
    );
}

#[test]
fn allowance_extension_cannot_mutate_a_session_before_a_completed_response() {
    let dir = tempfile::tempdir().unwrap();
    let mut fixture = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    fixture.open();
    let before = fixture.store.info().unwrap();
    let extension = command(
        &fixture.store,
        "extend",
        "investigator.extend_allowance",
        json!({"investigator_id":"agent","enrollment_sha256":"a".repeat(64),"allowance":4}),
        &["investigator_session:agent", "research_context:c", "scientific_grant:source"],
    );
    match fixture.store.investigator_admission(&extension) {
        Err(error) => assert!(error.to_string().contains("completed response boundary")),
        Ok(_) => panic!("extension accepted before a completed response"),
    }
    assert!(fixture.store.execute(&extension).is_err());
    assert_eq!(fixture.store.info().unwrap().head, before.head);
    assert_eq!(
        fixture.store.entity("investigator_session:agent").unwrap().unwrap().data["allowance"],
        3,
    );
}

#[test]
fn new_context_and_session_ids_cannot_bypass_dedup_but_explicit_replication_can_bind() {
    let dir = tempfile::tempdir().unwrap();
    let mut f = Fixture::new(dir.path(), "anthropic_direct", "", "investigator");
    f.open();
    f.bind();
    let original = f.store.entity("research_context:c").unwrap().unwrap();
    let mut policy = original.data["policy"].clone();
    policy["context_id"] = json!("c2");
    let prepare = command(
        &f.store,
        "retain-context2",
        "context.retain",
        policy,
        &[
            "research_context:c2",
            "message:m",
            "scientific_head:i",
            "scientific_grant:source",
        ],
    );
    let proof = match f.store.context_admission(&prepare).unwrap() {
        ContextAdmission::Pending(snapshot) => snapshot.compile().unwrap(),
        _ => panic!("new context expected"),
    };
    f.store.execute_context(proof).unwrap();
    let second = f.store.entity("research_context:c2").unwrap().unwrap();
    assert_eq!(
        second.data["request_sha256"],
        original.data["request_sha256"]
    );
    assert_ne!(
        second.data["manifest_sha256"],
        original.data["manifest_sha256"]
    );
    let open = command(
        &f.store,
        "open2",
        "investigator.open",
        json!({"investigator_id":"agent2","context_id":"c2","allowance":3}),
        &[
            "investigator_session:agent2",
            "research_context:c2",
            "scientific_grant:source",
        ],
    );
    let proof = investigator_proof(&f.store, &open).unwrap();
    f.store.execute_investigator(proof).unwrap();
    let budget = f.store.entity("budget:b").unwrap();
    let duplicate = command(
        &f.store,
        "duplicate",
        "execution.submit",
        json!({"execution_id":"e2","attempt_id":"a2","scope_id":"scope",
            "specification_sha256":f.spec,"instrument_sha256":f.instrument,"request_sha256":f.request,
            "resource_class":"investigator","reservation_nano_usd":100,"replication_of":null}),
        &[
            "execution_scope:scope",
            "budget:b",
            "execution:e2",
            "attempt:a2",
            "scientific_grant:source",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
        ],
    );
    let receipt = execute(&mut f.store, &duplicate);
    assert_eq!(receipt.outcome["reused"], true);
    assert_eq!(receipt.outcome["execution_id"], "e");
    assert_eq!(f.store.entity("budget:b").unwrap(), budget);
    assert!(f.store.entity("execution:e2").unwrap().is_none());
    let redirect = command(
        &f.store,
        "redirect",
        "investigator.bind_request",
        json!({"investigator_id":"agent2","execution_id":"e","attempt_id":"a"}),
        &[
            "investigator_session:agent2",
            "investigator_request:e",
            "research_context:c2",
            "execution:e",
            "attempt:a",
            "scientific_head:i",
            "scientific_grant:source",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
        ],
    );
    assert!(investigator_proof(&f.store, &redirect).is_err());
    assert_eq!(
        f.store
            .entity("investigator_request:e")
            .unwrap()
            .unwrap()
            .data["investigator_id"],
        "agent"
    );
    let mut replicate = duplicate;
    replicate.command_id = "replication".into();
    replicate.payload["replication_of"] = json!("e");
    let receipt = execute(&mut f.store, &replicate);
    assert_eq!(receipt.outcome["reused"], false);
    assert_eq!(
        f.store.entity("budget:b").unwrap().unwrap().data["totals"]["reserved_nano_usd"],
        "200"
    );
    let bind = command(
        &f.store,
        "bind2",
        "investigator.bind_request",
        json!({"investigator_id":"agent2","execution_id":"e2","attempt_id":"a2"}),
        &[
            "investigator_session:agent2",
            "investigator_request:e2",
            "research_context:c2",
            "execution:e2",
            "attempt:a2",
            "scientific_head:i",
            "scientific_grant:source",
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
        ],
    );
    let proof = investigator_proof(&f.store, &bind).unwrap();
    f.store.execute_investigator(proof).unwrap();
    assert_eq!(
        f.store
            .entity("investigator_request:e2")
            .unwrap()
            .unwrap()
            .data["investigator_id"],
        "agent2"
    );
    f.store.verify().unwrap();
}
