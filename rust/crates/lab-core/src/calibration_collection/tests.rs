use super::*;
use accounting::{Authority, Money};

struct Rows(BTreeMap<String, Entity>);
impl StateReader for Rows {
    fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.0.get(k).cloned())
    }
}
impl Rows {
    fn put(&mut self, kind: &str, id: &str, value: impl Serialize) {
        let e = created(kind, id, to_value(value).unwrap());
        self.0.insert(e.key.clone(), e);
    }
}

struct Fixture {
    rows: Rows,
    ticket: Ticket,
    consume: Envelope,
    cmd: Envelope,
    result: Option<Vec<u8>>,
    proof: Vec<u8>,
    exit: i32,
}
impl Fixture {
    fn new(exit: i32) -> Self {
        let mut r = Rows(BTreeMap::new());
        let hash = digest(b"generated");
        let t = Ticket {
            decision_sha256: hash.clone(),
            generation: "generated".into(),
            investigation_id: "inv".into(),
            plan_sha256: hash.clone(),
            budget_id: "alpha".into(),
            scope_id: "scope".into(),
            execution_id: "owned-execution".into(),
            attempt_id: "owned-attempt".into(),
            worker_id: "worker".into(),
            specification_sha256: digest(b"spec"),
            instrument_sha256: digest(b"instrument"),
            request_sha256: digest(b"request"),
            reservation_nano_usd: catechism_calibration::RESERVATION,
            unprovisioned_nano_usd: 2_290_771_426,
            prior_native_attempt: "older-import".into(),
            native_version_before_claim: 74,
            budget_version_before_submit: 175,
            imported_cpu_sha256: digest(b"imported obligation"),
            policy_id: "policy".into(),
            policy_pointer_version: 52,
        };
        let money = Money::new(t.reservation_nano_usd).unwrap();
        let ledger =
            accounting::new_first_execution(t.execution_id.clone(), t.attempt_id.clone(), money)
                .unwrap();
        let ledger = accounting::project_first_start_consumed(
            &accounting::project_first_claim(&ledger).unwrap(),
        )
        .unwrap();
        let totals = accounting::execution_contribution(&ledger).unwrap();
        let consume = t.prepare(Stage::ConsumeStart, Default::default()).unwrap();
        r.put(
            "budget",
            "alpha",
            ex::BudgetData {
                budget_id: t.budget_id.clone(),
                approval_sha256: hash.clone(),
                authority: Authority::new(money, money).unwrap(),
                totals,
                opening: None,
            },
        );
        r.put(
            "execution",
            &t.execution_id,
            ex::ExecutionData {
                execution_id: t.execution_id.clone(),
                investigation_id: Some(t.investigation_id.clone()),
                scope_id: t.scope_id.clone(),
                scope_sha256: hash.clone(),
                plan_sha256: t.plan_sha256.clone(),
                budget_id: t.budget_id.clone(),
                specification_sha256: t.specification_sha256.clone(),
                instrument_sha256: t.instrument_sha256.clone(),
                request_sha256: t.request_sha256.clone(),
                resource_class: ex::ResourceClass::Cpu,
                reservation_nano_usd: money,
                first_attempt_id: t.attempt_id.clone(),
                current_attempt_id: t.attempt_id.clone(),
                first_collection_id: None,
                hard_conflict: false,
                replication_of: None,
                grant_bindings: vec![],
                ledger,
                source_model: None,
                provisioning: None,
                admin_registry: None,
            },
        );
        r.put(
            "attempt",
            &t.attempt_id,
            ex::AttemptData {
                attempt_id: t.attempt_id.clone(),
                execution_id: t.execution_id.clone(),
                status: ex::AttemptStatus::StartConsumed,
                worker_id: Some(t.worker_id.clone()),
                consumption_command_id: Some(consume.command_id.clone()),
                collection_id: None,
                recovery_reason: None,
            },
        );
        r.put(
            "worker",
            &t.worker_id,
            ex::WorkerData {
                worker_id: t.worker_id.clone(),
                active_attempt_id: Some(t.attempt_id.clone()),
            },
        );
        r.put(
            "resource_capacity",
            "cpu",
            json!({"resource_class":"cpu","active_attempt_ids":["older-import",t.attempt_id]}),
        );
        r.put(
            "imported_capacity",
            "cpu",
            json!({"resource_class":"cpu","active_obligation_ids":["historical-credential"]}),
        );
        r.put(
            "calibration_ticket_use",
            &consume.command_id,
            json!({"attempt_id":t.attempt_id,"ticket_sha256":t.digest().unwrap(),
            "request_hash":request_hash(&consume).unwrap()}),
        );
        let mut proof = json!({"schema":if exit==0{"catechism-calibration-transport-proof/1"}else{"catechism-calibration-terminal-failure/1"},
            "sandbox_id":"sb-owned","task_id":"ta-owned","execution_id":t.execution_id,"attempt_id":t.attempt_id,
            "selection_sha256":t.request_sha256,"exit_code":exit,"create_request_sha256":digest(b"create")});
        for (name, wanted) in [
            ("create", "created"),
            ("task", "task_observed"),
            ("status", "terminal"),
        ] {
            let id = sandbox::phase_key(&t.attempt_id, name).unwrap();
            let response =
                json!({"sha256":digest(format!("reply-{name}").as_bytes()),"size_bytes":17});
            let request = json!({"sha256":digest(name.as_bytes()),"size_bytes":12});
            proof[format!("{name}_response_sha256")] = response["sha256"].clone();
            r.put("sandbox_phase",id.split_once(':').unwrap().1,json!({"attempt_id":t.attempt_id,"observation_id":name,
                "phase":name,"state":wanted,"sandbox_id":"sb-owned","task_id":if name=="task"{Some("ta-owned")}else{None},
                "prepared":request,"source_original":response,"raw_response":response,"consumption_command_id":consume.command_id,
                "consumption_sequence":17,"on_time":true}));
        }
        let result = (exit == 0).then(|| b"generated, unscored result".to_vec());
        if let Some(raw) = &result {
            proof["result_sha256"] = json!(digest(raw));
            proof["stdout_eof"] = json!(true);
            proof["stdout_request_sha256"] = json!(digest(b"stream request"));
            proof["stdout_frame_sha256s"] = json!([digest(b"stream frame")]);
        }
        let proof = canonical_artifact_record_bytes_v1(&proof).unwrap();
        let mut outputs = BTreeMap::new();
        for (name, raw) in [
            ("transport_proof", Some(proof.as_slice())),
            ("result", result.as_deref()),
        ] {
            if let Some(raw) = raw {
                let out = Output {
                    grant_id: format!("grant-{name}"),
                    grant_version: 1,
                    sha256: digest(raw),
                };
                r.put(
                    "scientific_grant",
                    &out.grant_id,
                    science::GrantData {
                        grant_id: out.grant_id.clone(),
                        investigation_id: "inv".into(),
                        artifact_sha256: out.sha256.clone(),
                        active: true,
                        size_bytes: raw.len() as u64,
                        provider_disclosure: Some(false),
                    },
                );
                outputs.insert(name.to_string(), out);
            }
        }
        let id = collection_id(&t.attempt_id).unwrap();
        let mut versions: BTreeMap<_, _> =
            r.0.iter()
                .filter(|(_, e)| e.kind != "imported_capacity")
                .map(|(k, v)| (k.clone(), v.version))
                .collect();
        versions.insert(key(KIND, &id), 0);
        let cmd = Envelope {
            schema_version: 2,
            command_id: id.clone(),
            command_type: COMMAND.into(),
            expected_head: None,
            preconditions: versions,
            payload: to_value(Collect {
                collection_id: id,
                attempt_id: t.attempt_id.clone(),
                outputs,
                projection: None,
            })
            .unwrap(),
        };
        Self {
            rows: r,
            ticket: t,
            consume,
            cmd,
            result,
            proof,
            exit,
        }
    }
    fn close(&self) -> Result<Transition, LabError> {
        transition(
            &self.cmd,
            &self.rows,
            &Evidence {
                ticket: &self.ticket,
                consumed: &self.consume,
                consumption_sequence: 17,
                result: self.result.as_deref(),
                transport_proof: &self.proof,
                observed_exit_code: self.exit,
            },
        )
    }
}

#[test]
fn both_known_exits_release_only_this_worker_and_keep_all_money_unknown_and_held() {
    for code in [0, 9] {
        let mut f = Fixture::new(code);
        let before = f.rows.0["budget:alpha"].data.clone();
        let prior = f.rows.0["imported_capacity:cpu"].clone();
        let terminal = f.close().unwrap();
        assert_eq!(terminal.outcome["settled"], false);
        assert_eq!(terminal.outcome["holds_released"], false);
        for row in terminal.writes {
            f.rows.0.insert(row.key.clone(), row);
        }
        assert_eq!(f.rows.0["budget:alpha"].data, before);
        assert_eq!(f.rows.0["imported_capacity:cpu"], prior);
        assert_eq!(
            f.rows.0["resource_capacity:cpu"].data["active_attempt_ids"],
            json!(["older-import"])
        );
        assert!(f.rows.0["worker:worker"].data["active_attempt_id"].is_null());
        let (_, a) = ex::attempt(&f.rows, &f.ticket.attempt_id).unwrap();
        assert_eq!(
            a.status,
            if code == 0 {
                ex::AttemptStatus::Completed
            } else {
                ex::AttemptStatus::Failed
            }
        );
        let (_, run) = ex::execution(&f.rows, &f.ticket.execution_id).unwrap();
        assert_eq!(
            run.ledger.nominal_reservation().get(),
            f.ticket.reservation_nano_usd
        );
        assert_eq!(run.ledger.attempts()[0].known_cost(), None);
        assert!(!run.ledger.attempts()[0].settled());
        assert!(f.close().is_err());
        f.rows
            .0
            .get_mut("scientific_grant:grant-transport_proof")
            .unwrap()
            .data["active"] = json!(false);
        assert!(ex::attempt(&f.rows, &f.ticket.attempt_id).is_ok());
    }
}

#[test]
fn altered_owner_output_and_pending_provider_record_cannot_release_capacity() {
    let mut f = Fixture::new(0);
    assert!(crate::decide(&f.cmd, &f.rows).is_err());
    let hold = f.rows.0["resource_capacity:cpu"].clone();
    f.rows.0.get_mut("worker:worker").unwrap().data["active_attempt_id"] = json!("foreign");
    assert!(f.close().is_err());
    f.rows.0.get_mut("worker:worker").unwrap().data["active_attempt_id"] =
        json!(f.ticket.attempt_id);
    let status = sandbox::phase_key(&f.ticket.attempt_id, "status").unwrap();
    f.rows.0.get_mut(&status).unwrap().data["state"] = json!("running");
    assert!(f.close().is_err());
    f.rows.0.get_mut(&status).unwrap().data["state"] = json!("terminal");
    f.rows.0.get_mut(&status).unwrap().data["consumption_command_id"] = json!("other");
    assert!(f.close().is_err());
    f.rows.0.get_mut(&status).unwrap().data["consumption_command_id"] = json!(f.consume.command_id);
    f.result = Some(b"altered".to_vec());
    assert!(f.close().is_err());
    assert_eq!(f.rows.0["resource_capacity:cpu"], hold);
}

fn timeout_fixture(timeout: ProviderTimeout) -> Fixture {
    let mut f=Fixture::new(17);
    let mut proof=decode_record_json(&f.proof).unwrap();
    let early=digest(b"early-provider-task");let source=digest(b"named-timeout-archive");
    for (phase,pin) in [("create",&early),("task",&early),("status",&source)] {
        let key=sandbox::phase_key(&f.ticket.attempt_id,phase).unwrap();
        f.rows.0.get_mut(&key).unwrap().data["source_original"]=json!({"sha256":pin,"size_bytes":56});
    }
    proof["schema"]=json!("catechism-calibration-provider-timeout/1");
    proof["exit_code"]=Value::Null;
    proof["provider_terminal"]=json!(timeout);
    proof["terminal_custody"]=json!({"origin":"named_mac_operator","collector_sha256":digest(b"collector"),
        "observation_sha256":digest(b"provider-observation"),"early_journal_sha256":early,"terminal_journal_sha256":source});
    f.proof=canonical_artifact_record_bytes_v1(&proof).unwrap();
    let hash=digest(&f.proof);
    f.cmd.payload["outputs"]["transport_proof"]["sha256"]=json!(hash);
    let grant=&mut f.rows.0.get_mut("scientific_grant:grant-transport_proof").unwrap().data;
    grant["artifact_sha256"]=json!(hash);grant["size_bytes"]=json!(f.proof.len());
    f
}

#[test]
fn provider_reported_timeout_records_no_exit_output_or_settlement() {
    for timeout in [ProviderTimeout::SandboxTimeout,ProviderTimeout::IdleTimeout] {
        let mut f=timeout_fixture(timeout);
        let original_budget=f.rows.0["budget:alpha"].data.clone();
        let cpu=f.rows.0["imported_capacity:cpu"].clone();
        let evidence=Evidence{ticket:&f.ticket,consumed:&f.consume,consumption_sequence:17,
            result:None,transport_proof:&f.proof,observed_exit_code:TerminalOutcome::ProviderTimeout(timeout)};
        let wrong=Evidence {observed_exit_code:TerminalOutcome::ProcessExit(124),..evidence};
        assert!(transition(&f.cmd,&f.rows,&wrong).is_err());
        let tr=transition(&f.cmd,&f.rows,&evidence).unwrap();
        assert_eq!(tr.outcome["exit_code"],Value::Null);
        assert_eq!(tr.outcome["provider_terminal"],json!(timeout));
        assert_eq!(tr.outcome["capacity_released"],true);
        assert_eq!(tr.outcome["settled"],false);assert_eq!(tr.outcome["holds_released"],false);
        assert_eq!(tr.outcome["scientific_claim"],false);
        let cid=f.cmd.command_id.clone();for w in tr.writes { f.rows.0.insert(w.key.clone(),w); }
        let (_,run)=ex::execution(&f.rows,&f.ticket.execution_id).unwrap();
        let collected=collected(&f.rows,&cid,&run).unwrap().unwrap();
        assert_eq!(collected.schema,PROVIDER_TERMINAL_SCHEMA);
        assert_eq!(collected.exit_code,None);assert_eq!(collected.provider_terminal,Some(timeout));
        assert_eq!(collected.attempt_status(),ex::AttemptStatus::Failed);
        assert_eq!(collected.outputs.keys().map(String::as_str).collect::<Vec<_>>(),vec!["transport_proof"]);
        assert_eq!(f.rows.0["budget:alpha"].data,original_budget);assert_eq!(f.rows.0["imported_capacity:cpu"],cpu);
        assert_eq!(f.rows.0["resource_capacity:cpu"].data["active_attempt_ids"],json!(["older-import"]));
        assert!(transition(&f.cmd,&f.rows,&evidence).is_err());
    }
}

#[test]
fn operational_timeout_keeps_private_proof_out_of_scientific_grants() {
    for reason in [ProviderTimeout::SandboxTimeout, ProviderTimeout::IdleTimeout] {
        let mut f = timeout_fixture(reason);
        let attempt = f.ticket.attempt_id.clone();
        let phase = sandbox::phase_key(&attempt, "status").unwrap();
        let receipt_id = format!("calibration-status-{}", digest(attempt.as_bytes()));
        f.rows.0.get_mut(&phase).unwrap().data["observation_id"] = json!(receipt_id);
        let pin = digest(&f.proof);
        // Even an existing private marker on the entire internal proof cannot transfer
        // its bytes. A read-only status reference is a different kind of record.
        f.rows.put("private_archive", &pin, json!({"sha256":pin, "bytes":f.proof.len(),
            "classification":"legacy_private_archive_v1"}));
        let e = Evidence { ticket:&f.ticket, consumed:&f.consume, consumption_sequence:17,
            result:None, transport_proof:&f.proof, observed_exit_code: TerminalOutcome::ProviderTimeout(reason) };
        assert!(provider::require_not_private(&f.rows,&pin).is_err());
        assert!(transition(&f.cmd,&f.rows,&e).is_err());
        f.cmd.payload["projection"] = json!(TIMEOUT_REFERENCE);
        assert!(request(&f.cmd).is_err());
        f.cmd.payload["outputs"] = json!({});
        f.cmd.preconditions.remove("scientific_grant:grant-transport_proof");
        let wrong = Evidence { observed_exit_code: TerminalOutcome::ProcessExit(124), ..e };
        assert!(transition(&f.cmd,&f.rows,&wrong).is_err());
        let projected = transition(&f.cmd,&f.rows,&e).unwrap();
        assert!(projected.writes.iter().all(|v| v.kind != "scientific_grant"));
        for row in projected.writes { f.rows.0.insert(row.key.clone(),row); }
        let (_, run)=ex::execution(&f.rows,&f.ticket.execution_id).unwrap();
        let data=collected(&f.rows,&f.cmd.command_id,&run).unwrap().unwrap();
        assert_eq!(data.schema,OPERATIONAL_SCHEMA);
        assert!(data.outputs.is_empty());
        let result=data.operational_evidence.unwrap();
        assert_eq!(result.status_receipt_id, receipt_id);
        assert_eq!(result.schema,TIMEOUT_REFERENCE);
        assert_eq!(result.status_response_sha256, f.rows.0[&phase].data["raw_response"]["sha256"]);
        assert!(provider::require_not_private(&f.rows,&pin).is_err());
    }
}
