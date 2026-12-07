//! Abrupt-child recovery checks run in a dedicated integration-test binary.
//! This keeps process creation separate from parallel unit tests holding other
//! stores' writer locks. All database fault injection is disposable test work.
use lab_core::{Envelope, LabError};
use lab_store::Store;
use rusqlite::Connection;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn command(id: &str, kind: &str, payload: Value) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: kind.into(),
        payload,
    }
}

// Invoked by this binary's parent test. With no explicit test-directory
// environment, this helper performs no work.
#[test]
fn crash_child_process() {
    let Ok(directory) = std::env::var("LAB_STORE_TEST_CHILD_DIRECTORY") else {
        return;
    };
    let mode = std::env::var("LAB_STORE_TEST_CHILD_MODE").unwrap();
    let path = Path::new(&directory).join("lab.db");
    let mut store = Store::open(&path, "g1").unwrap();
    let _fault_connection = if mode == "after_commit" {
        store
            .execute(&command(
                "child_session",
                "session.create",
                json!({"session_id":"child"}),
            ))
            .unwrap();
        None
    } else {
        assert_eq!(mode, "during_transaction");
        // Fault injection only: retain Store's actual writer lock while this
        // same child opens a separate connection to its disposable database.
        // Abrupt termination must discard this uncommitted mutation.
        let connection = Connection::open(&path).unwrap();
        connection
            .execute_batch("BEGIN IMMEDIATE; UPDATE store_meta SET head='uncommitted-corruption';")
            .unwrap();
        Some(connection)
    };
    fs::write(Path::new(&directory).join("ready"), b"ready").unwrap();
    loop {
        thread::sleep(Duration::from_millis(100));
    }
}

#[test]
fn process_loss_releases_lock_and_preserves_commit_boundary() {
    for mode in ["after_commit", "during_transaction"] {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("lab.db");
        drop(Store::create(&path, "g1").unwrap());
        let mut child = Command::new(std::env::current_exe().unwrap())
            .arg("--exact")
            .arg("crash_child_process")
            .arg("--nocapture")
            .env("LAB_STORE_TEST_CHILD_DIRECTORY", temp.path())
            .env("LAB_STORE_TEST_CHILD_MODE", mode)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let start = Instant::now();
        while !temp.path().join("ready").exists() && start.elapsed() < Duration::from_secs(10) {
            assert!(
                child.try_wait().unwrap().is_none(),
                "child exited before crash boundary"
            );
            thread::sleep(Duration::from_millis(10));
        }
        if !temp.path().join("ready").exists() {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child did not reach crash boundary");
        }
        assert!(matches!(
            Store::open(&path, "g1"),
            Err(LabError::Conflict(_))
        ));
        child.kill().unwrap();
        child.wait().unwrap();
        let mut reopened = Store::open(&path, "g1").unwrap();
        if mode == "after_commit" {
            assert_eq!(reopened.info().unwrap().sequence, 1);
            let receipt = reopened
                .execute(&command(
                    "child_session",
                    "session.create",
                    json!({"session_id":"child"}),
                ))
                .unwrap();
            assert_eq!(receipt.sequence, 1);
            assert_eq!(reopened.info().unwrap().sequence, 1);
        } else {
            assert_eq!(reopened.info().unwrap().sequence, 0);
            assert!(reopened.entity("session:child").unwrap().is_none());
        }
        reopened.verify().unwrap();
    }
}
