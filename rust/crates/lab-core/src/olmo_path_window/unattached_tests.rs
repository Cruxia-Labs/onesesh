use super::*;
use crate::olmo_recovery::parent_replication as replication;

fn historical() -> Window {
    let mut w: Window = serde_json::from_slice(include_bytes!("../olmo_recovery/window-1485.json")).unwrap();
    w.previous_sequence = replication::CLOSED_SEQUENCE;
    w.previous_head = replication::CLOSED_HEAD.into();
    w.previous_control_version = 292;
    w.authorized_window_sha256 = Some(REPLICATION_OWNER.into());
    w
}

fn opening(w: &Window) -> Envelope {
    Envelope {
        schema_version:2, command_id:w.command(false).unwrap(), command_type:OPEN.into(),
        expected_head:Some(w.previous_head.clone()), preconditions:BTreeMap::from([("lab:control".into(),292)]),
        payload:to_value(w).unwrap(),
    }
}

#[test]
fn unopened_successor_legacy_shape_survives_while_new_admission_rejects_old_approval() {
    let w=historical();
    assert!(w.shape().is_ok());
    assert!(w.check_fresh_open(&opening(&w), w.start_unix_seconds).is_err());
}

#[test]
fn unopened_successor_enforces_selected_decision_and_preserves_parent_submission() {
    let mut w=historical();
    let Some(policy)=super::unattached::SELECTED else {
        w.authorized_window_sha256=Some("a".repeat(64));
        assert!(w.shape().is_err());
        return;
    };
    w.authorized_window_sha256=Some(policy.owner.into());
    w.start_unix_seconds=policy.earliest;
    w.end_unix_seconds=policy.latest.min(policy.earliest+7200);
    w.role_window_sha256="b".repeat(64);
    w.shape().unwrap();
    let c=opening(&w);
    w.check_fresh_open(&c,w.start_unix_seconds).unwrap();
    assert!(w.check_fresh_open(&c,w.start_unix_seconds-1).is_err());
    assert!(w.check_fresh_open(&c,w.end_unix_seconds).is_err());
    for day in [1_796_385_600u64, 1_796_472_000u64] {
        if policy.earliest <= day && day+7200 <= policy.latest {
            let mut subsequent=w.clone();
            subsequent.start_unix_seconds=day; subsequent.end_unix_seconds=day+7200;
            subsequent.check_fresh_open(&opening(&subsequent),day).unwrap();
            assert!(subsequent.check_fresh_open(&opening(&subsequent),day+7200).is_err());
        }
    }
    let bad=[("owner",0),("physical",1),("source",2),("end",3)];
    for (reason,i) in bad {
        let mut wrong=w.clone();
        match i {
            0=>wrong.authorized_window_sha256=Some("f".repeat(64)),
            1=>wrong.role_window_sha256=policy.retired_physical.into(),
            2=>wrong.previous_head="0".repeat(64),
            _=>wrong.end_unix_seconds=policy.latest+1,
        }
        assert!(wrong.check_fresh_open(&opening(&wrong),w.start_unix_seconds).is_err(),"{reason}");
    }
    let mut submitted:Envelope=serde_json::from_slice(include_bytes!("../olmo_recovery/submit-1489.json")).unwrap();
    submitted.command_id=replication::command_id(&w).unwrap();
    submitted.expected_head=Some("9".repeat(64));
    submitted.preconditions.insert("lab:control".into(),293);
    submitted.payload["replication_of"]=json!(replication::SOURCE_EXECUTION);
    assert_eq!(replication::matches(&w, Role::Parent, &submitted).unwrap(),Some(true));
    submitted.payload["attempt_id"]=json!("another-attempt");
    assert_eq!(replication::matches(&w, Role::Parent, &submitted).unwrap(),Some(false));

    // Starting at a copied ledger in which this same window has already opened
    // must refuse a second transition before attempting any budget or GPU work.
    struct Rows(BTreeMap<String,Entity>);
    impl StateReader for Rows {
        fn entity(&self,k:&str)->Result<Option<Entity>,LabError>{Ok(self.0.get(k).cloned())}
    }
    let mut rows=Rows(BTreeMap::new());
    let mut add=|id:&str,version:u64,window:&Window|{
        let k=key(KIND,id);
        rows.0.insert(k.clone(),Entity{key:k,version,kind:KIND.into(),data:to_value(window).unwrap()});
    };
    let first:Window=serde_json::from_slice(include_bytes!("../olmo_recovery/window-1485.json")).unwrap();
    let second:Window=serde_json::from_slice(include_bytes!("../../../lab-store/src/replacement_storage/gpu_campaign/window-1488.json")).unwrap();
    add(CLOSED_WINDOW_ID,1,&first);add(replication::PRIOR_WINDOW,1,&second);add(olmo_funding::ACT,3,&w);
    assert!(current(&rows).unwrap().is_some());
    assert!(decide(&c,&rows).unwrap_err().to_string().contains("Different previous GPU window"));
}
