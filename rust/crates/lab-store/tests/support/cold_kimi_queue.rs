//! Offline, ordinary Store admission against a locally funded disposable authority.
//! The physical paid host's reserved_paid enrollment/issuer is a separate qualification.
use super::*;

const PRICE: i64 = 50_000_000_000;
const ROUTE: &str = "openrouter_inferencenet";

fn current(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    let mut cmd = command(store, id, kind, payload, keys);
    cmd.expected_head = Some(store.info().unwrap().head);
    cmd
}

fn get(store: &Store, key: &str) -> Value {
    store.entity(key).unwrap().unwrap().data
}

fn run(owner: &str, other: &str, interrupt_after_submit: bool) -> Value {
    let directory = tempfile::tempdir().unwrap();
    let database = directory.path().join("lab.db");
    let mut store = Store::create(&database, GENERATION).unwrap();
    let ctx = format!("{owner}-context");
    let plan = retained_json(
        &store,
        &json!({"fixture":"Tiny Kimi development forecast", "scientist":owner}),
    );
    let rid = sagrada_lab::sha256(
        &lab_core::canonical_record_bytes(&json!(["tiny_forecast_round_v1", "i", plan])).unwrap(),
    );
    let plan_grant = format!("forecast-plan-{rid}");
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
        json!({"session_id":"s","investigation_id":"i","question":"Which generated result would change the forecast?"}),
        &[],
    );
    ordinary(
        &mut store,
        "message",
        "message.append",
        json!({"session_id":"s","message_id":"question",
             "content":"Predict the direction of the development result for the supplied generated plan."}),
        &[],
    );
    science(
        &mut store,
        &format!("{plan_grant}-grant"),
        "science.grant",
        json!({"grant_id":plan_grant,"investigation_id":"i","artifact_sha256":plan,"active":true}),
        &[&format!("scientific_grant:{plan_grant}"), "investigation:i"],
    );
    ordinary(
        &mut store,
        &format!("{plan_grant}-accept"),
        "plan.accept",
        json!({"investigation_id":"i","plan_sha256":plan}),
        &["investigation:i"],
    );
    ordinary(
        &mut store,
        "begin",
        "investigation.mode",
        json!({"investigation_id":"i","mode":"execution"}),
        &["investigation:i"],
    );

    let grant_key = format!("scientific_grant:{plan_grant}");
    let ctx_key = format!("research_context:{ctx}");
    let session_key = format!("investigator_session:{owner}");
    let keep = current(
        &store,
        "retain",
        "context.retain",
        json!({
        "context_id":ctx, "investigation_id":"i","message_ids":["question"],"inventory_grant_ids":[plan_grant],
        "include_scientific_head":false,"route":ROUTE,"request_profile":"kimi_session_max_price_web_off_v2",
        "max_output_tokens":4096,"max_source_bytes":1048576,"ordered_ids":[format!("grant:{plan_grant}")],
        "pinned_ids":[],"excluded_ids":[],"tool_policy":{"schema_version":4,"profile":"lab_prediction_tools_v1",
        "evidence_grant_ids":[plan_grant],"executions":[],"max_result_bytes":1048576}}),
        &[&ctx_key, "message:question", &grant_key],
    );
    let ContextAdmission::Pending(snapshot) = store.context_admission(&keep).unwrap() else {
        panic!("new context")
    };
    store.execute_context(snapshot.compile().unwrap()).unwrap();
    let context = get(&store, &ctx_key);
    let request = context["request_sha256"].as_str().unwrap();
    let open = current(
        &store,
        &format!("{owner}-open"),
        "investigator.open",
        json!({"investigator_id":owner,"context_id":ctx,"allowance":4}),
        &[&ctx_key, &session_key, &grant_key, "investigation:i"],
    );
    let p = investigator_proof(&store, &open).unwrap();
    let opened = store.execute_investigator(p).unwrap();
    assert_eq!(opened.outcome["dispatch_authorized"], false);

    let approval = retained_json(
        &store,
        &json!({"schema_version":1,"budget_id":"legacy",
                                               "ceiling_nano_usd":2*PRICE,"released_nano_usd":PRICE}),
    );
    let fund = current(
        &store,
        "fund",
        "authority.install",
        json!({"budget_id":"legacy","approval_sha256":approval}),
        &["budget:legacy"],
    );
    execute(&mut store, &fund);
    let mut fixture = Fixture {
        store,
        source: plan.clone(),
    };
    provider_storage::install(&mut fixture, 1);
    let mut store = fixture.store;

    let (model, format) = lab_core::investigator::route_identity(ROUTE).unwrap();
    let spec = retained_json(
        &store,
        &json!({"schema_version":1,"kind":"investigator_provider_v1","route":ROUTE,
        "model":model,"continuation_format":format,"request_sha256":request}),
    );
    let instrument = retained_json(
        &store,
        &json!({"schema_version":4,"profile":lab_core::provider::CAPPED_KIMI_SESSION,
        "route":ROUTE,"model":model,"continuation_format":format,"adapter_release_sha256":"b".repeat(64),
        "transport_profile":"live_http_once_v1","timeout_seconds":600,"account_reference":"generated-kimi-account"}),
    );
    let mut grants = vec![plan_grant.clone()];
    for (part, sha) in [
        ("specification", spec.as_str()),
        ("instrument", instrument.as_str()),
        ("request", request),
    ] {
        let id = format!("{owner}-cold-{part}");
        science(
            &mut store,
            &format!("{id}-grant"),
            "science.grant",
            json!({"grant_id":id,"investigation_id":"i","artifact_sha256":sha,"active":true}),
            &[&format!("scientific_grant:{id}"), "investigation:i"],
        );
        grants.push(id);
    }
    grants.sort();
    let grant_keys: Vec<_> = grants
        .iter()
        .map(|id| format!("scientific_grant:{id}"))
        .collect();
    let scope = retained_json(
        &store,
        &json!({"schema_version":1,"investigation_id":"i","plan_sha256":plan,
        "budget_id":"legacy","entries":[{"specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,
        "resource_class":"investigator","maximum_reservation_nano_usd":PRICE,"grant_ids":grants}]}),
    );
    let sid = format!("{owner}-cold-scope");
    let eid = format!("{owner}-turn-0");
    let aid = format!("{owner}-attempt-0");
    let skey = format!("execution_scope:{sid}");
    let ekey = format!("execution:{eid}");
    let akey = format!("attempt:{aid}");
    let bind_key = format!("investigator_request:{eid}");
    let envelope = |store: &Store, id: &str, kind: &str, payload: Value, extra: &[&str]| {
        let keys: Vec<_> = extra
            .iter()
            .copied()
            .chain(grant_keys.iter().map(String::as_str))
            .collect();
        current(store, id, kind, payload, &keys)
    };
    ordinary(
        &mut store,
        "supervise",
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    let scope_command = envelope(
        &store,
        &format!("{owner}-cold-admit"),
        "execution.scope_admit",
        json!({"scope_id":sid,"investigation_id":"i","scope_sha256":scope}),
        &[&skey, "investigation:i", "budget:legacy"],
    );
    let scope_receipt = execute(&mut store, &scope_command);
    assert_eq!(scope_receipt.outcome["dispatch_authorized"], false);

    let start_queue = current(
        &store,
        &format!("{eid}-queue-open"),
        "lab.pause",
        json!({"paused":false}),
        &["lab:control"],
    );
    let queue_open = store.execute(&start_queue).unwrap();
    assert_eq!(queue_open.sequence, scope_receipt.sequence + 1);
    let submit = envelope(
        &store,
        &format!("{eid}-submit"),
        "execution.submit",
        json!({"execution_id":eid,"attempt_id":aid,"scope_id":sid,"specification_sha256":spec,"instrument_sha256":instrument,
              "request_sha256":request,"resource_class":"investigator","reservation_nano_usd":PRICE,"replication_of":null}),
        &[&skey, &ekey, &akey, "budget:legacy"],
    );
    let committed = execute(&mut store, &submit);
    if interrupt_after_submit {
        drop(store);
        store = Store::open(&database, GENERATION).unwrap();
        let ExecutionAdmission::Retained(receipt) = store.execution_admission(&submit).unwrap()
        else {
            panic!("lost submission receipt")
        };
        assert_eq!(receipt, committed);
    }
    let bind = envelope(
        &store,
        &format!("{eid}-bind"),
        "investigator.bind_request",
        json!({"investigator_id":owner,"execution_id":eid,"attempt_id":aid}),
        &[&ctx_key, &session_key, &bind_key, &ekey, &akey],
    );
    let old_head = store.info().unwrap();
    let mut foreign = bind.clone();
    foreign.payload["investigator_id"] = json!(other);
    assert!(investigator_proof(&store, &foreign).is_err());
    assert_eq!(store.info().unwrap(), old_head);
    let p = investigator_proof(&store, &bind).unwrap();
    let bound = store.execute_investigator(p).unwrap();
    assert_eq!(bound.outcome["provider_receipt"], "not_received");
    let storage_id = format!("{eid}-storage");
    let p = store
        .prepare_provider_storage(&storage_id, std::slice::from_ref(&eid))
        .unwrap();
    let allocated = store.execute_provider_storage(p).unwrap();
    assert_eq!(allocated.outcome["storage_only"], true);
    assert_eq!(allocated.outcome["funds_changed"], false);
    let close = current(
        &store,
        &format!("{eid}-queue-close"),
        "lab.pause",
        json!({"paused":true}),
        &["lab:control"],
    );
    let closed = store.execute(&close).unwrap();
    assert_eq!(
        [
            committed.sequence,
            bound.sequence,
            allocated.sequence,
            closed.sequence
        ],
        [
            queue_open.sequence + 1,
            queue_open.sequence + 2,
            queue_open.sequence + 3,
            queue_open.sequence + 4
        ]
    );
    assert_eq!(
        get(&store, "budget:legacy")["totals"]["reserved_nano_usd"],
        PRICE.to_string()
    );
    store.verify().unwrap();
    drop(store);

    let mut store = Store::open(&database, GENERATION).unwrap();
    let head = store.info().unwrap();
    let funds = get(&store, "budget:legacy");
    assert_eq!(store.receipt(&storage_id).unwrap().unwrap(), allocated);
    assert_eq!(store.execute(&close).unwrap(), closed);
    let ExecutionAdmission::Retained(receipt) = store.execution_admission(&submit).unwrap() else {
        panic!("retained submit")
    };
    assert_eq!(receipt, committed);
    let InvestigatorAdmission::Retained(receipt) = store.investigator_admission(&bind).unwrap()
    else {
        panic!("retained bind")
    };
    assert_eq!(receipt, bound);
    let binding = get(&store, &bind_key);
    assert_eq!(binding["turn_index"], 0);
    assert!(binding.get("prepared_turn_id").is_none());
    assert_eq!(
        binding["context_manifest_sha256"],
        context["manifest_sha256"]
    );
    assert_eq!(get(&store, &session_key)["pending_request"], eid);
    assert_eq!(get(&store, &akey)["status"], "queued");
    assert_eq!(get(&store, &ekey)["scope_sha256"], scope);
    assert_eq!(
        get(&store, &format!("provider_storage_allocation:{eid}"))["entry"]["investigator_id"],
        owner
    );
    assert_eq!(store.info().unwrap(), head);
    assert_eq!(get(&store, "budget:legacy"), funds);
    json!({"investigator_id":owner,"round_id":rid,"context_id":ctx,"request_sha256":request,"request_bytes":context["request_bytes"],
           "manifest_sha256":context["manifest_sha256"],"specification_sha256":spec,"instrument_sha256":instrument,
           "plan_sha256":plan,"investigation_id":"i","scope_id":sid,"close_command_id":closed.command_id,
           "scope_sha256":scope,"reservation_nano_usd":PRICE,"queue_sequence":closed.sequence,
           "queue_head":closed.head,"execution_id":eid,"attempt_id":aid})
}

#[test]
fn funded_web_off_kimi_cold_queues_reopen_on_two_disposable_stores() {
    let first = run("tiny-kimi-first", "tiny-kimi-second", true);
    let second = run("tiny-kimi-second", "tiny-kimi-first", false);
    for k in [
        "round_id",
        "context_id",
        "request_sha256",
        "manifest_sha256",
        "scope_sha256",
        "queue_head",
        "execution_id",
        "attempt_id",
    ] {
        assert_ne!(first[k], second[k], "{k}");
    }
    println!("TINY_KIMI_LOCAL_RUST_QUEUES {}", json!([first, second]));
}
