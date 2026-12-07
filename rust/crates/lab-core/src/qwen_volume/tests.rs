use super::*;
#[derive(Default)]
struct Rows(BTreeMap<String, Entity>);
impl StateReader for Rows {
    fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
        Ok(self.0.get(k).cloned())
    }
}
impl Rows {
    fn put(&mut self, e: Entity) {
        self.0.insert(e.key.clone(), e);
    }
    fn run(&mut self, c: &Envelope, s: &Scope, o: Option<&Observation>) -> Result<(), LabError> {
        validate_envelope(c)?;
        let out = transition(c, self, s, o)?;
        for e in out.writes {
            self.put(e);
        }
        Ok(())
    }
    fn cmd(
        &self,
        s: &Scope,
        op: Operation,
        kind: &str,
        time: u64,
        o: Option<&Observation>,
        fence: Option<Value>,
    ) -> Envelope {
        let (_, verb) = [
            (INTENT, "intent"),
            (CONSUME, "consume"),
            (OBSERVE, "observe"),
        ]
        .into_iter()
        .find(|v| v.0 == kind)
        .unwrap();
        let mut pre = BTreeMap::from([(KEY.into(), self.0.get(KEY).map_or(0, |x| x.version))]);
        if kind == INTENT {
            pre.insert("budget:legacy".into(), self.0["budget:legacy"].version);
        }
        let p = Request {
            operation: op,
            scope_sha256: s.pin().unwrap(),
            selection_sha256: op.pin().into(),
            observed_unix_seconds: time,
            original_sha256: o.map(|x| x.original_sha256.clone()),
            copy_proof_sha256: fence.as_ref().map(|_| "5".repeat(64)),
            consumer_fence: fence,
        };
        Envelope {
            schema_version: 2,
            command_type: kind.into(),
            command_id: op.id(verb),
            expected_head: Some("1".repeat(64)),
            preconditions: pre,
            payload: json!(p),
        }
    }
}
fn fixture() -> (Rows, Scope) {
    let mut r = Rows::default();
    let old = Money::new(OLD_HOLD).unwrap();
    let ledger = account::new_first_execution(EXECUTION.into(), ATTEMPT.into(), old).unwrap();
    let ledger =
        account::project_first_start_consumed(&account::project_first_claim(&ledger).unwrap())
            .unwrap();
    let ledger =
        account::project_remote_collection(&ledger, ATTEMPT, account::Status::Failed, false)
            .unwrap();
    let owner = "generated-qwen-investigation";
    let pin = "a".repeat(64);
    r.put(created("execution",EXECUTION,json!({"execution_id":EXECUTION,"investigation_id":owner,"scope_id":"generated-scope",
 "scope_sha256":pin,"plan_sha256":pin,"budget_id":"legacy","specification_sha256":pin,"instrument_sha256":pin,
 "request_sha256":pin,"resource_class":"cpu","reservation_nano_usd":OLD_HOLD,"first_attempt_id":ATTEMPT,"current_attempt_id":ATTEMPT,
 "first_collection_id":null,"hard_conflict":false,"replication_of":null,"grant_bindings":[],"ledger":ledger})));
    let id = calibration_collection::collection_id(ATTEMPT).unwrap();
    r.put(created(calibration_collection::KIND,&id,json!({"schema":calibration_collection::OPERATIONAL_SCHEMA,"qualification_profile":"generated",
 "cost_profile":calibration_collection::COST,"collection_id":id,"investigation_id":owner,"execution_id":EXECUTION,"attempt_id":ATTEMPT,
 "worker_id":"generated-worker","consumption_command_id":"generated-start","consumption_sequence":1582,"ticket_sha256":pin,
 "request_sha256":pin,"exit_code":null,"provider_terminal":"sandbox_timeout","outputs":{}})));
    let authority = account::Authority::new(
        Money::new(ENVELOPE).unwrap(),
        Money::new(NEW_RELEASE).unwrap(),
    )
    .unwrap();
    let totals = account::execution_contribution(&ledger).unwrap();
    r.put(created(
        "budget",
        "legacy",
        json!({"budget_id":"legacy","approval_sha256":pin,"authority":authority,"totals":totals}),
    ));
    let s = Scope {
        schema: "qwen-asset-volume-scope/1".into(),
        closed_head: pin.clone(),
        decision_sha256: pin,
        valid_from_unix_seconds: 5,
        create_until_unix_seconds: 20,
        seed_until_unix_seconds: 55,
        retire_at_unix_seconds: 60,
        retire_until_unix_seconds: 100,
    };
    (r, s)
}
#[test]
fn all_three_assets_have_one_operation_and_independent_persistent_holds() {
    let (mut r, s) = fixture();
    let volume = "vo-XXXXXXXXXXXXXXXXXXXXXX";
    for (index, op) in [Operation::Create, Operation::Seed, Operation::Retire]
        .into_iter()
        .enumerate()
    {
        let at = if op == Operation::Retire { 65 } else { 10 };
        let intent = r.cmd(&s, op, INTENT, at, None, None);
        assert!(decide(&intent, &r).is_err());
        r.run(&intent, &s, None).unwrap();
        assert!(r.run(&intent, &s, None).is_err());
        let f=(op==Operation::Retire).then(||json!({"scope_sha256":s.pin().unwrap(),"volume_id":volume,"head":"1".repeat(64),"sequence":1599,
   "observed_unix_seconds":at,"new_consumers_fenced":true,"active_consumers":0,"uncertain_consumers":0,"writers":0,"copies_verified":true}));
        let consume = r.cmd(&s, op, CONSUME, at, None, f);
        r.run(&consume, &s, None).unwrap();
        assert!(r.run(&consume, &s, None).is_err());
        let obs = Observation {
            original_sha256: format!("{:064x}", index + 1),
            original_bytes: 300,
            volume_id: volume.into(),
        };
        let c = r.cmd(&s, op, OBSERVE, at, Some(&obs), None);
        assert!(r.run(&c, &s, None).is_err());
        r.run(&c, &s, Some(&obs)).unwrap();
        assert!(r.run(&c, &s, Some(&obs)).is_err());
        let before = add_contributions(&r, IndexedBudget::empty()).unwrap();
        let (_, budget) = execution::budget(&r, "legacy").unwrap();
        assert_eq!(
            budget.totals.reserved_nano_usd.get(),
            i128::from(OLD_HOLD) + before.reserved_nano_usd.get()
        );
        assert_eq!(before.spent_nano_usd.get(), 0);
        assert!(r
            .0
            .contains_key(&format!("private_archive:{}", obs.original_sha256)));
        if op != Operation::Create {
            let e = enrollment(&r).unwrap().unwrap();
            assert_eq!(e.volume_id, volume);
            assert_eq!(e.new_consumers_fenced, op == Operation::Retire);
        }
    }
    assert_eq!(
        add_contributions(&r, IndexedBudget::empty())
            .unwrap()
            .reserved_nano_usd
            .get(),
        2_100_000_000
    );
}
#[test]
fn missing_seed_foreign_consumers_and_stale_fences_fail_closed() {
    let (mut r, s) = fixture();
    let vol = "vo-XXXXXXXXXXXXXXXXXXXXXX";
    let c = r.cmd(&s, Operation::Seed, INTENT, 10, None, None);
    assert!(r.run(&c, &s, None).is_err());
    let e = created(
        CONSUMER,
        vol,
        json!({"schema":"qwen-volume-consumer/1","volume_id":vol,"pair_sha256":"b".repeat(64),"role":"verify","execution_id":"one",
  "active_attempt_id":"missing-ack-attempt","reservation_pending":true,"collection_id":null}),
    );
    r.put(e.clone());
    assert!(consumer_idle(&r, vol).is_err());
    let mut e = e;
    e.data["active_attempt_id"] = Value::Null;
    e.data["reservation_pending"] = json!(false);
    e.data["collection_id"] = json!("completed-read");
    r.put(e.clone());
    assert!(consumer_idle(&r, vol).is_ok());
    e.data["unrecognized"] = json!(1);
    r.put(e);
    assert!(consumer_idle(&r, vol).is_err());
    let expired = r.cmd(&s, Operation::Create, INTENT, 21, None, None);
    assert!(r.run(&expired, &s, None).is_err());
}
