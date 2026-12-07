use super::*;
use rusqlite::{OpenFlags, TransactionBehavior};

struct PrivateTemp(tempfile::TempDir);
impl Drop for PrivateTemp {
    fn drop(&mut self) {
        // Controls are intentionally immutable in use. Only disposable fixture
        // teardown restores permissions; the production module has no reset.
        if let Ok(entries) = fs::read_dir(self.0.path()) {
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().ends_with(".database-capacity-v1") {
                    let _ = fs::set_permissions(e.path(), fs::Permissions::from_mode(0o700));
                }
            }
        }
    }
}
fn fixture() -> (PrivateTemp, PathBuf, Connection, Profile) {
    let temp = PrivateTemp(tempfile::tempdir().unwrap());
    fs::set_permissions(temp.0.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let path = fs::canonicalize(temp.0.path()).unwrap().join("lab.db");
    let conn = Connection::open(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    conn.busy_timeout(std::time::Duration::from_millis(20)).unwrap();
    conn.execute_batch("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA foreign_keys=ON;
        CREATE TABLE data(id INTEGER PRIMARY KEY, value BLOB); CREATE TABLE head(value INTEGER); INSERT INTO head VALUES(0);").unwrap();
    // SQLite may have created its sidecars before the explicit database chmod.
    for suffix in ["-wal", "-shm"] {
        let p = super::suffix(&path, suffix);
        if p.exists() { fs::set_permissions(p, fs::Permissions::from_mode(0o600)).unwrap(); }
    }
    let profile = Profile { schema_version: 1, profile: PROFILE.into(), authority_generation: "generated-generation".into(),
        expected_head: "a".repeat(64), page_size: number(&conn, "PRAGMA page_size").unwrap(),
        ordinary_max_pages: 16, hard_max_pages: 64 };
    (temp, path, conn, profile)
}
fn install(path: &Path, conn: &Connection, profile: &Profile) -> Guard {
    Guard::install(path, conn, profile, &profile.authority_generation, &profile.expected_head, true).unwrap()
}
fn commit_blob(conn: &mut Connection, guard: &Guard, access: Access, bytes: u64) {
    let prepared = guard.prepare_write(conn, access).unwrap();
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
    let sqlite_bytes = i64::try_from(bytes).expect("fixture blob size fits SQLite INTEGER");
    tx.execute("INSERT INTO data(value) VALUES(zeroblob(?1))", [sqlite_bytes]).unwrap();
    tx.execute("UPDATE head SET value=value+1", []).unwrap();
    guard.check_before_commit(&tx, &prepared).unwrap();
    tx.commit().unwrap();
}
fn count(conn: &Connection) -> i64 { conn.query_row("SELECT COUNT(*) FROM data", [], |r| r.get(0)).unwrap() }
fn head(conn: &Connection) -> i64 { conn.query_row("SELECT value FROM head", [], |r| r.get(0)).unwrap() }

#[test]
fn limits_include_full_database_wal_padding_and_shm_without_claiming_reservation() {
    let (_temp, _path, _conn, profile) = fixture();
    let l = profile.limits().unwrap();
    assert_eq!(l.maximum_database_bytes, profile.hard_max_pages * profile.page_size);
    assert!(l.maximum_wal_bytes >= 32 + profile.hard_max_pages * (profile.page_size + 24) + 65536);
    assert!(l.maximum_shm_bytes >= 32768);
    for ordinary in [0, profile.hard_max_pages, u64::MAX] {
        assert!(Profile { ordinary_max_pages: ordinary, ..profile.clone() }.limits().is_err());
    }
    assert!(Profile { page_size: 1000, ..profile.clone() }.limits().is_err());
    assert!(Profile { hard_max_pages: u64::MAX, ..profile.clone() }.limits().is_err());
}

#[test]
fn install_requires_exact_paused_head_and_preserves_canonical_head() {
    let (_temp, path, conn, profile) = fixture();
    for (generation, target, paused) in [("other", profile.expected_head.as_str(), true),
        (profile.authority_generation.as_str(), "different", true),
        (profile.authority_generation.as_str(), profile.expected_head.as_str(), false)] {
        assert!(Guard::install(&path, &conn, &profile, generation, target, paused).is_err());
        assert!(!control_directory(&path).exists());
    }
    let before = head(&conn);
    let guard = install(&path, &conn, &profile);
    assert_eq!(head(&conn), before);
    assert!(!guard.status(&conn).unwrap().physical_capacity_reserved);
    assert!(Guard::install(&path, &conn, &profile, &profile.authority_generation, &profile.expected_head, true).is_err());
}

#[test]
fn missing_marker_is_not_installed_and_corrupt_marker_fails_closed() {
    let (_temp, path, conn, profile) = fixture();
    assert!(Guard::open(&path, &conn, &profile.authority_generation).unwrap().is_none());
    assert!(!control_directory(&path).exists());
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o777)).unwrap();
    assert!(Guard::open(&path, &conn, &profile.authority_generation).unwrap().is_none());
    fs::set_permissions(path.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::create_dir(control_directory(&path)).unwrap();
    fs::set_permissions(control_directory(&path), fs::Permissions::from_mode(0o500)).unwrap();
    assert!(Guard::open(&path, &conn, &profile.authority_generation).is_err());
}

#[test]
fn ordinary_full_rollback_preserves_head_and_protected_space_remains_usable() {
    let (_temp, path, mut conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    let _prepared = guard.prepare_write(&conn, Access::Ordinary).unwrap();
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        tx.execute("UPDATE head SET value=99", []).unwrap();
        assert!(tx.execute("INSERT INTO data(value) VALUES(zeroblob(100000))", []).is_err());
    }
    assert_eq!(head(&conn), 0);
    assert_eq!(count(&conn), 0);
    assert_eq!(guard.status(&conn).unwrap().wal_bytes, 0);
    commit_blob(&mut conn, &guard, Access::Protected, 100000);
    assert_eq!(head(&conn), 1);
    assert!(number(&conn, "PRAGMA page_count").unwrap() > profile.ordinary_max_pages);
    assert!(guard.prepare_write(&conn, Access::Ordinary).is_err());
    commit_blob(&mut conn, &guard, Access::Protected, 1000);
    assert_eq!(head(&conn), 2);
}

#[test]
fn protected_hard_limit_rolls_back_and_never_resets_the_allowance() {
    let (_temp, path, mut conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    commit_blob(&mut conn, &guard, Access::Ordinary, 100);
    let _prepared = guard.prepare_write(&conn, Access::Protected).unwrap();
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        tx.execute("UPDATE head SET value=99", []).unwrap();
        assert!(tx.execute("INSERT INTO data(value) VALUES(zeroblob(400000))", []).is_err());
    }
    assert_eq!(head(&conn), 1);
    assert_eq!(count(&conn), 1);
    assert_eq!(guard.status(&conn).unwrap().wal_bytes, 0);
}

#[test]
fn busy_checkpoint_refuses_then_writer_can_continue_after_reader_closes() {
    let (_temp, path, mut conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    commit_blob(&mut conn, &guard, Access::Ordinary, 100);
    let reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.execute_batch("BEGIN").unwrap();
    assert_eq!(count(&reader), 1);
    assert!(guard.prepare_write(&conn, Access::Ordinary).is_err());
    assert_eq!(head(&conn), 1);
    reader.execute_batch("ROLLBACK").unwrap();
    drop(reader);
    commit_blob(&mut conn, &guard, Access::Ordinary, 100);
    assert_eq!(count(&conn), 2);
}

#[test]
fn status_does_not_checkpoint_or_create_new_files() {
    let (_temp, path, mut conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    commit_blob(&mut conn, &guard, Access::Ordinary, 100);
    let snapshot = || {
        [path.clone(), suffix(&path, "-wal"), suffix(&path, "-shm"), control_directory(&path).join("profile.json")]
            .iter().map(|p| { let m = fs::metadata(p).unwrap(); (m.len(), m.mtime(), m.mtime_nsec()) }).collect::<Vec<_>>()
    };
    let before = snapshot();
    for _ in 0..3 { assert!(guard.status(&conn).unwrap().wal_bytes > 0); }
    assert_eq!(snapshot(), before);
}

#[test]
fn no_spill_under_cache_pressure_and_postwrite_tamper_rolls_back() {
    let (_temp, path, mut conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    conn.pragma_update(None, "cache_size", 1).unwrap();
    let prepared = guard.prepare_write(&conn, Access::Protected).unwrap();
    {
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate).unwrap();
        tx.execute("INSERT INTO data(value) VALUES(zeroblob(100000))", []).unwrap();
        assert_eq!(guard.status(&tx).unwrap().wal_bytes, 0);
        tx.pragma_update(None, "cache_spill", true).unwrap();
        assert!(guard.check_before_commit(&tx, &prepared).is_err());
    }
    assert_eq!(count(&conn), 0);
    assert!(guard.status(&conn).is_err());
}

#[test]
fn cold_open_keeps_control_and_database_identity_and_limit() {
    let (_temp, path, mut conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    commit_blob(&mut conn, &guard, Access::Ordinary, 100);
    let hash = guard.status(&conn).unwrap().profile_sha256;
    let profile_bytes = lab_core::canonical_record_bytes(&serde_json::to_value(&profile).unwrap()).unwrap();
    assert_ne!(hash, sagrada_lab::sha256(&profile_bytes));
    drop(guard); drop(conn);
    let conn = Connection::open(&path).unwrap();
    conn.pragma_update(None, "synchronous", "FULL").unwrap();
    conn.pragma_update(None, "foreign_keys", true).unwrap();
    let guard = Guard::open(&path, &conn, &profile.authority_generation).unwrap().unwrap();
    assert_eq!(guard.status(&conn).unwrap().profile_sha256, hash);
    assert_eq!(guard.profile(), &profile);
    assert_eq!(head(&conn), 1);
    assert!(Guard::open(&path, &conn, "other-generation").is_err());
}

#[test]
fn replaced_linked_or_mutable_controls_and_sidecars_are_refused() {
    let (_temp, path, conn, profile) = fixture();
    let guard = install(&path, &conn, &profile);
    let control = control_directory(&path).join("profile.json");
    fs::hard_link(&control, path.with_file_name("extra-control-link")).unwrap();
    assert!(guard.status(&conn).is_err());
    fs::remove_file(path.with_file_name("extra-control-link")).unwrap();
    fs::set_permissions(&control, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(guard.status(&conn).is_err());
    fs::set_permissions(&control, fs::Permissions::from_mode(0o400)).unwrap();
    guard.status(&conn).unwrap();
    let side = suffix(&path, "-journal");
    std::os::unix::fs::symlink(&control, &side).unwrap();
    assert!(guard.status(&conn).is_err());
    fs::remove_file(side).unwrap();
}
