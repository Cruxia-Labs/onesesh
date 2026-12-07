//! Closed projection registration only; real commits are in existing_host tests.
use super::*;
#[test]
fn window_counter_exact_kind_projects_and_rebuilds_without_secondary_indexes() {
    let connection=Connection::open_in_memory().unwrap();
    connection.execute_batch("PRAGMA foreign_keys=OFF;").unwrap();
    connection.execute_batch(SCHEMA).unwrap();
    let entity=Entity {key:"existing_host_window_starts:projection-fixture".into(),
        kind:"existing_host_window_starts".into(),version:1,
        data:json!({"projection_fixture":true})};
    lab_core::validate_entity_key(&entity.key).unwrap();
    project(&connection,&entity,1).unwrap();
    let mut state=MemoryState::default();
    state.created.insert(entity.key.clone(),1);state.updated.insert(entity.key.clone(),1);
    state.entities.insert(entity.key.clone(),entity);
    verify_projections(&connection,&state).unwrap();
    for table in ["investigation_current","lab_control","queue_current","queue_dependencies","message_index"] {
        let count:i64=connection.query_row(&format!("SELECT count(*) FROM {table}"),[],|r|r.get(0)).unwrap();
        assert_eq!(count,0,"{table}");
    }
    for kind in ["existing_host_window","existing_host_window_start","existing_host_window_starts_extra"] {
        let unknown=Entity{key:format!("{kind}:projection-fixture"),kind:kind.into(),version:1,data:Value::Null};
        assert!(lab_core::validate_entity_key(&unknown.key).is_err());
        assert!(matches!(project(&connection,&unknown,2),Err(LabError::Storage(message)) if message=="unsupported entity projection"));
    }
    let control=Entity{key:"lab:control".into(),kind:"lab".into(),version:1,data:json!({"paused":true})};
    project(&connection,&control,2).unwrap();
    state.created.insert(control.key.clone(),2);state.updated.insert(control.key.clone(),2);state.entities.insert(control.key.clone(),control);
    verify_projections(&connection,&state).unwrap();
    connection.execute("UPDATE lab_control SET paused=0",[]).unwrap();
    assert!(verify_projections(&connection,&state).is_err());
}
