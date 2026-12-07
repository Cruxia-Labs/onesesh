use super::*;
use crate::{read_entity, read_info, read_receipt};
use serde_json::json;
use std::{
    fs,
    path::{Path, PathBuf},
};

fn command(id: &str, kind: &str, data: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        command_type: kind.into(),
        payload: data,
        expected_head: None,
        preconditions: BTreeMap::new(),
    }
}

#[test]
fn historical_prefix_reopens_old_versions_and_never_accepts_a_write() {
    let dir = tempfile::tempdir().unwrap();
    let mut store = Store::create(
        &dir.path().join("disposable.db"),
        "generated-calibration-history",
    )
    .unwrap();
    let c = command("s", "session.create", json!({"session_id":"s"}));
    let receipt = store.execute(&c).unwrap();
    let cut = store.info().unwrap();
    store
        .execute(&command(
            "q",
            "investigation.create",
            json!({"session_id":"s","investigation_id":"q","question":"generated?"}),
        ))
        .unwrap();
    let n = store.info().unwrap();
    let historical = history::prefix(&store.connection, &cut).unwrap();
    assert_eq!(read_info(&historical).unwrap(), cut);
    assert_eq!(read_receipt(&historical, "s").unwrap().unwrap(), receipt);
    assert!(read_entity(&historical, "investigation:q")
        .unwrap()
        .is_none());
    assert!(historical
        .execute("DELETE FROM command_receipts", [])
        .is_err());
    assert_eq!(store.info().unwrap(), n);
    let bad = StoreInfo {
        head: "0".repeat(64),
        ..cut
    };
    assert!(history::prefix(&store.connection, &bad).is_err());
}

#[test]
#[ignore = "requires the private root-selected Ohio proposal file paths"]
fn selected_ohio_inputs_match_real_operator_commands_and_reject_unrelated_operations() {
    let dir = PathBuf::from(std::env::var_os("CATECHISM_SELECTED_PROPOSAL").unwrap());
    let original: PostCampaignEpisode = serde_json::from_slice(
        &fs::read(Path::new(
            &std::env::var_os("CATECHISM_SELECTED_ORIGIN").unwrap(),
        ))
        .unwrap(),
    )
    .unwrap();
    let read = |n: &str| fs::read(dir.join(format!("{n}.json"))).unwrap();
    let (plan, scope, grants, spec, ins, req) = (
        read("ohio-calibration-plan"),
        read("ohio-scope"),
        read("ohio-input-grants"),
        read("specification"),
        read("instrument"),
        read("request"),
    );
    let s =
        CalibrationScope::from_inputs(original.clone(), &plan, &scope, &grants, &spec, &ins, &req)
            .unwrap();
    let q = command(
        s.investigation_id(),
        "investigation.create",
        json!({"session_id":s.session_id(),"investigation_id":s.investigation_id(),"question":s.plan["question"]}),
    );
    s.check_command(&q).unwrap();
    for (i, g) in s.input_grants().iter().enumerate() {
        let parents: Vec<_> = if i == 3 {
            s.grants[..3]
                .iter()
                .map(|x| x.grant_id.clone())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .collect()
        } else {
            vec![]
        };
        let mut c = command(
            &g.grant_id,
            "science.grant",
            json!({"grant_id":g.grant_id,"investigation_id":s.investigation_id(),"active":true,
            "artifact_sha256":g.sha256,"source_grant_ids":parents,"provider_disclosure":false}),
        );
        for p in &parents {
            c.preconditions.insert(format!("scientific_grant:{p}"), 1);
        }
        c.preconditions
            .insert(format!("scientific_grant:{}", g.grant_id), 0);
        s.check_command(&c).unwrap();
        s.check_upload(&g.sha256, g.size).unwrap();
        c.payload["provider_disclosure"] = json!(true);
        assert!(s.check_command(&c).is_err());
    }
    for key in [
        "budget:legacy",
        "attempt:someone-else",
        "operating_policy:active",
        "scientific_grant:other",
    ] {
        assert!(s.check_entity_key(key).is_err());
    }
    assert!(s
        .check_upload(&s.grants[1].sha256, s.grants[1].size + 1)
        .is_err());
    assert!(s.check_receipt_id("other").is_err());
    let mut other = req.clone();
    other.push(b' ');
    assert!(
        CalibrationScope::from_inputs(original, &plan, &scope, &grants, &spec, &ins, &other)
            .is_err()
    );
    assert!(s
        .check_command(&command("run", "execution.submit", json!({})))
        .is_err());
}

#[test]
fn calibration_grant_and_archive_provenance_agree_in_sql_and_replay() {
    use lab_core::{Entity, StateReader};
    use rusqlite::{params, Connection};
    let conn = Connection::open_in_memory().unwrap();
    conn.execute_batch("CREATE TABLE events (sequence INTEGER PRIMARY KEY, head TEXT, event_json TEXT);
                         CREATE TABLE entities (key TEXT PRIMARY KEY, updated_sequence INTEGER);").unwrap();
    let mut replay = crate::MemoryState::default();
    let pin = "6e1e1242b2fc9037706061800453fa061aec0257fbc61d95fc2e3ce134d899a7";
    let grant = Entity { key:"scientific_grant:source".into(), kind:"scientific_grant".into(),
        version:1, data:json!({"artifact_sha256":pin}) };
    let mark = Entity { key:format!("private_archive:{pin}"), kind:"private_archive".into(),
        version:1, data:json!({"sha256":pin}) };
    for (seq, row, kind) in [(2u64, &grant,"science.grant"), (7,&mark,"authority.handoff_revoke")] {
        let head = format!("{seq:064x}");
        conn.execute("INSERT INTO events VALUES (?1,?2,?3)", params![seq as i64,head,json!({"command":{"type":kind}}).to_string()]).unwrap();
        conn.execute("INSERT INTO entities VALUES (?1,?2)", params![row.key,seq as i64]).unwrap();
        replay.updated.insert(row.key.clone(),seq);
        replay.track_source(row,kind,&head);
    }
    let sql = crate::SqlReader(&conn);
    for (key, kind, expected) in [
        (&grant.key, "science.grant", Some(format!("{:064x}", 2))),
        (&mark.key, "authority.handoff_revoke", Some(format!("{:064x}", 7))),
        (&mark.key, "science.grant", None),
    ] {
        assert_eq!(sql.entity_source_head(key, kind).unwrap(), expected);
        assert_eq!(replay.entity_source_head(key, kind).unwrap(), expected);
    }
    for (earlier,later,wanted) in [(&grant.key,&mark.key,true),(&mark.key,&grant.key,false),(&grant.key,&grant.key,false)] {
        assert_eq!(sql.last_write_precedes(earlier,later).unwrap(),wanted);
        assert_eq!(replay.last_write_precedes(earlier,later).unwrap(),wanted);
    }
}
