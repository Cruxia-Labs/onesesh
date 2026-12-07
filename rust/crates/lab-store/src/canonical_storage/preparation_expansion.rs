//! A preparation-name expansion preserves the old archive journal. Its new
//! canonical plan is the first publication through the selected successor guard.
use super::*;
use rusqlite::{Connection, OpenFlags};
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArchiveBootstrap {
    pub schema_version: u32,
    pub store: StoreInfo,
    pub previous_plan_sha256: String,
    pub successor_plan_sha256: String,
    pub new_file_ceiling: u64,
    pub artifacts_predecessor_sha256: String,
    pub provider_predecessor_sha256: String,
    pub archive_predecessor_identity_sha256: String,
    pub archive_successor_sha256: String,
    pub preparation_charged: PublicationLimits,
}

pub struct PreparedArchiveExpansion {
    pub bootstrap: ArchiveBootstrap,
    pub new_plan_bytes: Vec<u8>,
    pub artifacts: PreparedPublicationEpochV2,
    pub provider_private: PreparedPublicationEpochV2,
    pub legacy_private: PreparedPublicationEpochV2,
}

fn quiescent(connection: &Connection, expected: &StoreInfo) -> Result<(), LabError> {
    need(
        crate::read_info(connection)? == *expected,
        "archive expansion Store tip changed",
    )?;
    let pause = crate::read_entity(connection, "lab:control")?
        .ok_or_else(|| invalid("archive expansion needs explicit pause"))?;
    need(
        pause.data == serde_json::json!({"paused":true}),
        "archive expansion requires pause",
    )?;
    let outstanding: bool = connection.query_row(
        "SELECT EXISTS (
            SELECT 1 FROM entities WHERE kind='attempt'
              AND json_extract(data_json,'$.status') IN ('queued','dispatching','start_consumed')
            UNION ALL
            SELECT 1 FROM entities a WHERE a.kind='provider_storage_allocation'
              AND NOT EXISTS (SELECT 1 FROM entities c WHERE c.key=
                'provider_storage_closure:' || json_extract(a.data_json,'$.entry.execution_id'))
            UNION ALL
            SELECT 1 FROM entities a WHERE a.kind='reconciliation_observation_allocation'
              AND NOT EXISTS (SELECT 1 FROM entities c WHERE c.key=
                'reconciliation_observation_record:' || substr(a.key,length('reconciliation_observation_allocation:')+1))
        )", [], |r| r.get(0),
    ).map_err(storage)?;
    need(
        !outstanding,
        "archive expansion has unreconciled attempts or provider allocation",
    )
}

pub(crate) fn next_plan(
    old: &CanonicalStoragePlanV1,
    old_hash: &str,
    ceiling: u64,
) -> Result<(CanonicalStoragePlanV1, Vec<u8>, String), LabError> {
    let mut next = old.clone();
    let plan = &mut next.legacy_private.plan;
    need(
        ceiling > plan.preparation_growth.maximum_files,
        "archive preparation file limit must increase",
    )?;
    // This identity has no dependency on the canonical hash that contains it.
    let identity = record(&(
        "legacy_private_preparation_names_v3",
        old_hash,
        &plan.allocation_identity_sha256,
        ceiling,
    ))?;
    plan.allocation_identity_sha256 = sagrada_lab::sha256(&identity);
    plan.preparation_growth.maximum_files = ceiling;
    next.validate()?;
    let bytes = record(&next)?;
    let hash = sagrada_lab::sha256(&bytes);
    Ok((next, bytes, hash))
}

fn origin(archives: &ArchiveStore, digest: &str) -> Result<CanonicalStoragePlanV1, LabError> {
    lab_core::validate_digest(digest)?;
    let raw = archives.read(digest).map_err(storage)?;
    need(
        raw.len() <= MAX_PLAN_BYTES && sagrada_lab::sha256(&raw) == digest,
        "old canonical plan custody differs",
    )?;
    let plan: CanonicalStoragePlanV1 =
        serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(storage)?;
    plan.validate()?;
    need(
        record(&plan)? == raw,
        "noncanonical predecessor storage plan",
    )?;
    Ok(plan)
}

impl Store {
    /// No object or marker is written. Physical installation uses sealed preimages
    /// and places the archive successor first, while normal service admission is fenced.
    pub fn prepare_archive_name_expansion(
        &self,
        expected: &StoreInfo,
        ceiling: u64,
    ) -> Result<PreparedArchiveExpansion, LabError> {
        self.prepare_archive_names_guarded(expected, ceiling, quiescent)
    }

    fn prepare_archive_names_guarded(
        &self,
        expected: &StoreInfo,
        ceiling: u64,
        gate: impl Fn(&Connection,&StoreInfo)->Result<(),LabError>,
    ) -> Result<PreparedArchiveExpansion, LabError> {
        need(
            std::sync::Arc::strong_count(&self._writer_lock) == 1,
            "archive expansion requires the sole writer",
        )?;
        gate(&self.connection, expected)?;
        let current = self.canonical_storage_status()?;
        let (next, bytes, hash) = next_plan(&current.plan, &current.plan_sha256, ceiling)?;
        let consumed = current.legacy_private.preparation_charged;
        let cap = next.legacy_private.plan.preparation_growth;
        need(
            consumed
                .maximum_files
                .checked_add(2)
                .is_some_and(|n| n <= cap.maximum_files)
                && consumed
                    .maximum_payload_bytes
                    .checked_add(2 * bytes.len() as u64)
                    .is_some_and(|n| n <= cap.maximum_payload_bytes),
            "successor bootstrap plan does not fit preparation allocation",
        )?;
        let artifacts = self
            .artifacts
            .prepare_publication_epoch_v2(&current.artifacts.plan, &next.artifacts.plan(&hash))
            .map_err(storage)?;
        let provider_private = self
            .private_artifacts
            .prepare_publication_epoch_v2(
                &current.provider_private.plan,
                &next.provider_private.plan(&hash),
            )
            .map_err(storage)?;
        let legacy_private = self
            .private_archives
            .prepare_preparation_name_expansion_v3(
                &current.legacy_private.plan,
                &next.legacy_private.plan,
            )
            .map_err(storage)?;
        need(
            matches!(
                self.private_archives.read(&hash),
                Err(lab_artifacts::Error::Missing)
            ),
            "successor plan already present or unreadable before expansion",
        )?;
        let bootstrap = ArchiveBootstrap {
            schema_version: 1,
            store: expected.clone(),
            previous_plan_sha256: current.plan_sha256.clone(),
            successor_plan_sha256: hash,
            new_file_ceiling: ceiling,
            artifacts_predecessor_sha256: artifacts.predecessor_sha256.clone(),
            provider_predecessor_sha256: provider_private.predecessor_sha256.clone(),
            archive_predecessor_identity_sha256: legacy_private
                .predecessor_stable_identity_sha256
                .clone(),
            archive_successor_sha256: sagrada_lab::sha256(&legacy_private.journal_bytes),
            preparation_charged: consumed,
        };
        gate(&self.connection, expected)?;
        need(
            current == self.canonical_storage_status()?,
            "archive expansion input changed",
        )?;
        Ok(PreparedArchiveExpansion {
            bootstrap,
            new_plan_bytes: bytes,
            artifacts,
            provider_private,
            legacy_private,
        })
    }

    /// A mixed three-root installation cannot open as a live Store. Hold the same
    /// writer lock and open SQLite read-only, publish one derived private control
    /// object under the new archive guard, and leave all canonical records untouched.
    pub fn bootstrap_archive_name_expansion(
        path: &Path,
        ticket: &ArchiveBootstrap,
    ) -> Result<ArtifactRef, LabError> {
        Self::bootstrap_archive_names_guarded(path,ticket,quiescent,ordinary_bootstrap_reader,|_|Ok(()),|path|{
        let a = ArtifactStore::open(&crate::artifact_path(&path)).map_err(storage)?;
        let p = ArtifactStore::open(&crate::provider_private_path(&path)).map_err(storage)?;
        let l = ArchiveStore::open(&crate::private_archive_path(&path)).map_err(storage)?;
            Ok((a,p,l))
        }, |_,result|Ok(result))
    }

    fn bootstrap_archive_names_guarded<R>(
        path: &Path,
        ticket: &ArchiveBootstrap,
        gate: impl Fn(&Connection,&StoreInfo)->Result<(),LabError>,
        reader: fn(&Path)->rusqlite::Result<Connection>,
        seal: impl Fn(&Path)->Result<(),LabError>,
        roots: impl Fn(&Path)->Result<(ArtifactStore,ArtifactStore,ArchiveStore),LabError>,
        finish: impl FnOnce(&ArchiveStore,ArtifactRef)->Result<R,LabError>,
    ) -> Result<R, LabError> {
        need(
            ticket.schema_version == 1 && ticket.store.schema_version == crate::SCHEMA_VERSION,
            "archive bootstrap protocol differs",
        )?;
        let path = crate::resolved_parent(path)?;
        crate::check_store_paths(&path, false)?;
        crate::check_header(&path)?;
        let _lock = crate::writer_lock(&path)?;
        seal(&path)?;
        let c = reader(&path).map_err(storage)?;
        crate::check_schema(&c)?;
        gate(&c, &ticket.store)?;
        let (a,p,l) = roots(&path)?;
        let old = origin(&l, &ticket.previous_plan_sha256)?;
        identities(&old, &a, &p, &l, &ticket.store.generation)?;
        let (next, bytes, hash) =
            next_plan(&old, &ticket.previous_plan_sha256, ticket.new_file_ceiling)?;
        need(
            hash == ticket.successor_plan_sha256,
            "archive bootstrap canonical hash differs",
        )?;
        let previous_public = old.artifacts.plan(&ticket.previous_plan_sha256);
        let previous_provider = old.provider_private.plan(&ticket.previous_plan_sha256);
        let a_epoch = a
            .prepare_publication_epoch_v2(&previous_public, &next.artifacts.plan(&hash))
            .map_err(storage)?;
        let p_epoch = p
            .prepare_publication_epoch_v2(&previous_provider, &next.provider_private.plan(&hash))
            .map_err(storage)?;
        need(
            a_epoch.predecessor_sha256 == ticket.artifacts_predecessor_sha256
                && p_epoch.predecessor_sha256 == ticket.provider_predecessor_sha256,
            "bootstrap requires exact original public and provider journals",
        )?;
        need(
            l.retained_preparation_identity_v3(&old.legacy_private.plan)
                .map_err(storage)?
                == ticket.archive_predecessor_identity_sha256,
            "archive predecessor chain differs",
        )?;
        let status = l.partitioned_publication_status().map_err(storage)?;
        need(
            status.plan == next.legacy_private.plan,
            "archive successor must already be selected",
        )?;
        let initial = ticket.preparation_charged;
        let charged = PublicationLimits {
            maximum_files: initial
                .maximum_files
                .checked_add(2)
                .ok_or_else(|| invalid("archive preparation count overflow"))?,
            maximum_payload_bytes: initial
                .maximum_payload_bytes
                .checked_add(2 * bytes.len() as u64)
                .ok_or_else(|| invalid("archive bootstrap size overflow"))?,
        };
        let result = match l.read(&hash) {
            Ok(held) => {
                need(
                    held == bytes && status.preparation_charged == charged,
                    "reconcile partial bootstrap publication",
                )?;
                l.verify_preparation_publication_after_v3(
                    &ticket.archive_successor_sha256,
                    &hash,
                    bytes.len() as u64,
                )
                .map_err(storage)?;
                // A lost acknowledgement can leave the link visible before its
                // directory is durable. The exact-existing put syncs both.
                l.put(&bytes).map_err(storage)?
            }
            Err(lab_artifacts::Error::Missing) => {
                need(
                    status.preparation_charged == initial
                        && l.partitioned_publication_marker_sha256().map_err(storage)?
                            == ticket.archive_successor_sha256,
                    "reconcile archive charges before publishing new plan",
                )?;
                l.put(&bytes).map_err(storage)?
            }
            Err(e) => return Err(storage(e)),
        };
        need(
            result.sha256 == hash
                && l.read(&hash).map_err(storage)? == bytes
                && l.partitioned_publication_status()
                    .map_err(storage)?
                    .preparation_charged
                    == charged,
            "archive bootstrap publication or retained charge differs",
        )?;
        l.verify_preparation_publication_after_v3(
            &ticket.archive_successor_sha256,
            &hash,
            bytes.len() as u64,
        )
        .map_err(storage)?;
        gate(&c, &ticket.store)?;
        seal(&path)?;
        finish(&l,result)
    }
}
// Selected successor addition inside lab-store::canonical_storage::preparation_expansion.
// The ordinary preparation and bootstrap commands retain their generic quiescence test.
const ORIGINAL_PROJECTION: &str = "3151a62af667ac82e4497fb09760080e46d1b6a9c08a2058dae6eff0af7c67aa";
const ORIGINAL_PENDING: &str = "34e9554022ff3aecf321975a7495afae8de53dd818507ce991ec0557083a6c68";
const ORIGINAL_HEAD: &str = "99f1a653690d54a3f1045af18b2eb2c2a8f7862072978b0ad931245d40686cc2";
const PREFIX: &[u8] = b"1sesh-entity-projection-v1\0";

fn rows_in_custody(c: &Connection) -> Result<(usize, String, Vec<(String,String)>),LabError> {
    use sha2::{Digest,Sha256};
    let mut state = Sha256::new(); state.update(PREFIX);
    let mut query = c.prepare("SELECT key,kind,version,data_json FROM entities ORDER BY key COLLATE BINARY").map_err(storage)?;
    let mut rows = query.query([]).map_err(storage)?;
    let mut count=0; let mut pending=Vec::new();
    while let Some(row) = rows.next().map_err(storage)? {
        let key:String=row.get(0).map_err(storage)?;
        let kind:String=row.get(1).map_err(storage)?;
        let version:i64=row.get(2).map_err(storage)?;
        let raw:String=row.get(3).map_err(storage)?;
        count+=1;
        let mut member=Sha256::new(); member.update(PREFIX);
        for field in [&key,&kind,&version.to_string(),&raw] {
            let size=(field.len() as u64).to_be_bytes();
            for h in [&mut state,&mut member] {h.update(size); h.update(field.as_bytes());}
        }
        if kind=="attempt" {
            let body:serde_json::Value=serde_json::from_str(&raw).map_err(storage)?;
            if let Some(status @ ("queued"|"dispatching"|"start_consumed"))=body.get("status").and_then(|v|v.as_str()) {
                pending.push((format!("{:x}",member.finalize()),status.to_owned()));
            }
        }
    }
    Ok((count,format!("{:x}",state.finalize()),pending))
}

fn preserve_1427(c:&Connection,tip:&StoreInfo)->Result<(),LabError>{
    need(tip.sequence==1427 && tip.schema_version==22 && tip.head==ORIGINAL_HEAD
        && tip.generation=="rust-paused-authority-2881" && crate::read_info(c)?==*tip,
        "stopped Ohio authority changed")?;
    let (count,hash,pending)=rows_in_custody(c)?;
    need(count==3355 && hash==ORIGINAL_PROJECTION &&
        pending==[(ORIGINAL_PENDING.to_owned(),"start_consumed".to_owned())],
        "stopped Ohio entities or original uncertain obligation changed")?;
    // The captured projection binds every budget, reservation, pause, admission,
    // and allocation row. Recheck the two explicit unclosed allocation classes.
    let nonzero:bool=c.query_row("SELECT EXISTS (
        SELECT 1 FROM entities a WHERE a.kind='provider_storage_allocation' AND NOT EXISTS
         (SELECT 1 FROM entities c WHERE c.key='provider_storage_closure:' || json_extract(a.data_json,'$.entry.execution_id'))
        UNION ALL SELECT 1 FROM entities a WHERE a.kind='reconciliation_observation_allocation' AND NOT EXISTS
         (SELECT 1 FROM entities c WHERE c.key='reconciliation_observation_record:' || substr(a.key,length('reconciliation_observation_allocation:')+1)))",
        [],|r|r.get(0)).map_err(storage)?;
    need(!nonzero && crate::read_entity(c,"lab:control")?.is_some_and(|p|p.data==serde_json::json!({"paused":true})),
         "unexpected new admission, reconciliation allocation or pause state")
}

impl Store {
    pub(crate) fn verify_ohio_1427_obligations(c:&Connection, expected:&StoreInfo)->Result<(),LabError>{
        preserve_1427(c,expected)
    }
    pub fn prepare_ohio_1427_archive_names(&self, expected:&StoreInfo, ceiling:u64)
        ->Result<PreparedArchiveExpansion,LabError>{
        need(ceiling==1184,"archive name ceiling is outside the selected correction")?;
        let current=self.canonical_storage_status()?;
        need(current.plan_sha256=="e7add9745dc41524b2d08ca2ebabde63e8826b6f8feb509345af76bca0d05c2e" &&
             current.legacy_private.plan.preparation_growth==PublicationLimits {maximum_files:1024,maximum_payload_bytes:402653184} &&
             current.legacy_private.preparation_charged==PublicationLimits {maximum_files:1024,maximum_payload_bytes:30689084} &&
             [current.artifacts.publication_attempts,current.provider_private.publication_attempts,current.legacy_private.publication_attempts]==[511,300,512],
             "current Ohio plan or paid preparation history differs")?;
        let cut=self.prepare_archive_names_guarded(expected,ceiling,preserve_1427)?;
        need(cut.artifacts.predecessor_sha256=="b286af2d6e80c45f37f3fe108be767250cd15e1116edfb8caa05e0f4f91d4f5a" &&
             cut.provider_private.predecessor_sha256=="0a40486cf7912f48a55f777c6cfb039679ba2f7c3d72e94e250c897f0dbfd70f" &&
             cut.legacy_private.predecessor_sha256=="87c27afafd746dd445a8fb01c8a5dee19bc41605e2d13e2be84bdbf054898a1b",
             "stopped predecessor markers changed")?;
        Ok(cut)
    }

    /// Called by the offline manager with an independently sealed stopped-file
    /// identity. The usual writer lock remains held across the checks/publication.
    #[cfg(target_os="linux")]
    pub fn bootstrap_ohio_1427_archive_names(
        e: &crate::replacement_storage::PausedDiskEnrollment, ticket:&ArchiveBootstrap,
        stopped_database_sha256:&str,
    ) -> Result<(ArtifactRef,String),LabError>{
        const OLD:&str="e7add9745dc41524b2d08ca2ebabde63e8826b6f8feb509345af76bca0d05c2e";
        need(ticket.previous_plan_sha256==OLD && ticket.new_file_ceiling==1184 &&
            ticket.store.sequence==1427 && ticket.store.head==ORIGINAL_HEAD &&
            ticket.artifacts_predecessor_sha256=="b286af2d6e80c45f37f3fe108be767250cd15e1116edfb8caa05e0f4f91d4f5a" &&
            ticket.provider_predecessor_sha256=="0a40486cf7912f48a55f777c6cfb039679ba2f7c3d72e94e250c897f0dbfd70f" &&
            ticket.preparation_charged==PublicationLimits {maximum_files:1024,maximum_payload_bytes:30689084},
            "incorrect 1427 archive bootstrap selection")?;
        lab_core::validate_digest(stopped_database_sha256)?;
        let verify=|path:&Path|{
            crate::sealed_restore::absent_sidecars(path)?;
            let _=crate::sealed_restore::verify_database_bytes(path,stopped_database_sha256)?;
            Ok(())
        };
        Self::bootstrap_archive_names_guarded(&e.database,ticket,preserve_1427,ordinary_bootstrap_reader,verify,
            |_|crate::replacement_storage::archive_name_recovery_roots(e),
            |archive,object|Ok((object,archive.partitioned_publication_marker_sha256().map_err(storage)?)))
    }
}

#[cfg(test)]
#[test]
fn ohio_1427_projection_matches_independent_framing_and_detects_mutation() {
    let c=Connection::open_in_memory().unwrap();
    c.execute_batch("CREATE TABLE entities(key,kind,version,data_json);
        INSERT INTO entities VALUES('attempt:example','attempt',7,'{\"status\":\"start_consumed\"}');").unwrap();
    let expected="60c9f0a28f00a7f30b2f88fa876f629088227a5131039ff3159a861cf43df88f";
    let (n,all,pending)=rows_in_custody(&c).unwrap();
    assert_eq!((n,all.as_str()),(1,expected));
    assert_eq!(pending,[(expected.to_owned(),"start_consumed".to_owned())]);
    c.execute("UPDATE entities SET version=8",[]).unwrap();
    let (_,all,pending)=rows_in_custody(&c).unwrap();
    assert_ne!(all,expected);assert_ne!(pending[0].0,expected);
}

// Shared handler takes the opener only after acquiring its lock and validating the caller's seal.
fn ordinary_bootstrap_reader(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NOFOLLOW | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

#[cfg(target_os = "linux")]
fn ohio_1427_stopped_reader(path: &Path) -> rusqlite::Result<Connection> {
    Connection::open_with_flags(
        crate::sealed_restore::immutable_uri(path),
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
}

#[cfg(all(test, target_os = "linux"))]
mod ohio_1427_bootstrap_reader_tests {
    use super::*;
    use std::fs;

    #[test]
    fn stopped_wal_database_leaves_no_sidecars_during_or_after_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("reference#point?100%.sqlite");
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE entries(val); INSERT INTO entries VALUES(42);").unwrap();
        drop(writer);
        crate::sealed_restore::absent_sidecars(&path).unwrap();
        let seal = sagrada_lab::sha256(&fs::read(&path).unwrap());
        let reader = ohio_1427_stopped_reader(&path).unwrap();
        assert_eq!(reader.query_row("SELECT val FROM entries", [], |r| r.get::<_, i64>(0)).unwrap(), 42);
        assert!(reader.execute("UPDATE entries SET val=0", []).is_err());
        crate::sealed_restore::absent_sidecars(&path).unwrap();
        crate::sealed_restore::verify_database_bytes(&path, &seal).unwrap();
        drop(reader);
        crate::sealed_restore::absent_sidecars(&path).unwrap();
        crate::sealed_restore::verify_database_bytes(&path, &seal).unwrap();
    }

    #[test]
    fn ordinary_reader_preserves_visibility_of_committed_wal_frames() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ongoing.sqlite");
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL; PRAGMA wal_autocheckpoint=0; CREATE TABLE entries(val); PRAGMA wal_checkpoint(TRUNCATE); INSERT INTO entries VALUES(42);").unwrap();
        assert!(crate::sealed_restore::absent_sidecars(&path).is_err());
        let reader = ordinary_bootstrap_reader(&path).unwrap();
        assert_eq!(reader.query_row("SELECT val FROM entries", [], |r| r.get::<_, i64>(0)).unwrap(), 42);
        assert!(reader.execute("UPDATE entries SET val=0", []).is_err());
    }

    #[test]
    fn ordinary_reader_of_closed_wal_database_would_break_final_seal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("closed.sqlite");
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL; CREATE TABLE entries(val);").unwrap();
        drop(writer);
        crate::sealed_restore::absent_sidecars(&path).unwrap();
        let reader = ordinary_bootstrap_reader(&path).unwrap();
        assert_eq!(reader.query_row("SELECT count(*) FROM entries", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        assert!(crate::sealed_restore::absent_sidecars(&path).is_err());
        assert_eq!(fs::metadata(dir.path().join("closed.sqlite-wal")).unwrap().len(), 0);
        assert!(fs::metadata(dir.path().join("closed.sqlite-shm")).unwrap().len() > 0);
    }
}

// This administrative backend holds the stopped authority lock. Only bootstrap can publish,
// and its only output object is the mechanically derived canonical geometry.
#[cfg(target_os="linux")]
pub(crate) mod ohio_1477 {
    use super::*;
    pub const ORIGINAL: &str = "b168dd384033b936b038baba6832b799ee6b97ed254bc24136634a536b10be4c";
    pub const PUBLIC: &str = "1cb3fbf1e873bf1b05e05e82cb42930f611bd665c76cd32b8b32addd0adfc91e";
    pub const PROVIDER: &str = "cffe644b885d8f908665898c700b00a1edc9c48608a9d7cb8d9ae7a214521682";
    pub const ARCHIVE: &str = "ff475e15eb3eb4da466a007d0a88c083c20e1d31a4de6b50fb3996d0a9198b67";
    pub const BEFORE: &str = "01379274f231f892c391939c39e78212cf709196e8ddedf0bf08d0997b53b648";
    pub const HEAD: &str = "3f3fd0cbf0efd88bf7c73c96056c9430de1cfade67da24333ecd100b9377da63";
    pub const CEILING: u64 = 1536;
    pub const OBJECTS: &[(&str,u64)]=&[
        ("98315c988b4bfd9d74fa6736bb2f00e37c781c4959d8932b46a18846483bc2b2",22381),
        ("e82fcab953cc8da191d61b9f80555109d5689baf6341c8680bf47c22fdc3dca8",758),
        ("bfcd89173b44a4f5454ae1126b6410f29207e6cb3b1933f23d89687e8eb30613",3871),
        ("8edd8477c4019aad9a7c7b0c1dc10483483f893884e9762151d478231c141dd3",1013),
        ("a642c15e42d7ddc8b7ff922d9511327d7f361c55756f2eedbd7a57092f502998",4126),
        ("3c77cfafcdcb7664cad701781add19a0ea586de5b9f1b980f9b6da2acc6b5646",1018),
        ("087f2cd118fdbfa163f57e0845d0c325f933744311547b7b011fe77d4f138746",4131),
    ];
    pub fn charged() -> PublicationLimits {PublicationLimits{maximum_files:1184,maximum_payload_bytes:31542038}}
    pub fn ticket(t:&ArchiveBootstrap)->Result<(),LabError>{
        need(t.schema_version==1 && t.store.sequence==1477 && t.store.schema_version==22 && t.store.head==HEAD &&
             t.store.generation=="rust-paused-authority-2881" && t.previous_plan_sha256==ORIGINAL &&
             t.successor_plan_sha256=="32760eeb31861f0775506e9f6cc86bd5548c0f1deaa94363daa9157c3675d40f" && t.new_file_ceiling==CEILING && t.preparation_charged==charged() &&
             t.artifacts_predecessor_sha256==PUBLIC && t.provider_predecessor_sha256==PROVIDER,
             "Incorrect stopped 1477 storage expansion selection")
    }
    pub fn objects(archive:&ArchiveStore)->Result<(),LabError>{
        for &(id,bytes) in OBJECTS{
            let raw=archive.read(id).map_err(storage)?;
            need(raw.len() as u64==bytes && sagrada_lab::sha256(&raw)==id,"Changed retained original evidence")?;
        }
        Ok(())
    }
    fn gate(conn:&Connection,tip:&StoreInfo)->Result<(),LabError>{
        let cut:serde_json::Value=lab_core::decode_record_json(include_bytes!("archive-cut-1477.json"))?;
        need(crate::read_info(conn)?==*tip && tip.sequence==1477 && tip.head==HEAD &&
             serde_json::to_value(tip).map_err(storage)?==cut["checkpoint"]["database"]["tip"] &&
             crate::read_entity(conn,"lab:control")?.is_some_and(|e|e.version==288 && e.data==serde_json::json!({"paused":true})),
             "Stopped authority changed")?;
        let receipts=cut["receipts"].as_object().ok_or_else(||invalid("missing original receipts"))?;
        for row in receipts.values(){
            let id=row["command_id"].as_str().ok_or_else(||invalid("invalid original receipt"))?;
            need(serde_json::to_value(crate::read_receipt(conn,id)?).map_err(storage)?==*row,"Changed original receipt")?;
        }
        need(receipts.len()==21 && crate::read_receipt(conn,
            "olmo-path-attribute-25caaf6a5a467f8aedfebdb4f7e468f90eac7dc8542c9a9f279ecb193d1f1665")?.is_none(),
            "Different recovery boundary")
    }
    fn seal(path:&Path)->Result<(),LabError>{
        crate::sealed_restore::absent_sidecars(path)?;
        crate::sealed_restore::verify_database_bytes(path,"826c672cd7f861db4989e1c8852fb66be6082b9e9de447bf93371af021a37cdb")?;
        Ok(())
    }
    impl Store {
        pub fn prepare_ohio_1477_archive_names(e:&crate::replacement_storage::PausedDiskEnrollment,expected:&StoreInfo)
            ->Result<PreparedArchiveExpansion,LabError>{
            let path=crate::resolved_parent(&e.database)?;
            crate::check_store_paths(&path,false)?;crate::check_header(&path)?;
            let _lock=crate::writer_lock(&path)?;
            seal(&path)?;
            let c=ohio_1427_stopped_reader(&path).map_err(storage)?;
            crate::check_schema(&c)?;gate(&c,expected)?;
            let(a,p,l)=crate::replacement_storage::archive_name_recovery_roots(e)?;
            let current=status(&a,&p,&l,&expected.generation)?;
            need(current.plan_sha256==ORIGINAL && current.legacy_private.preparation_charged==charged() &&
                 current.legacy_private.plan.preparation_growth==PublicationLimits{maximum_files:1184,maximum_payload_bytes:402653184} &&
                 [current.artifacts.publication_attempts,current.provider_private.publication_attempts,current.legacy_private.publication_attempts]==[521,318,592],
                 "Incorrect stopped allowance")?;
            l.sealed_publication_descendant(BEFORE,585,ARCHIVE).map_err(storage)?;
            objects(&l)?;
            let(next,bytes,id)=next_plan(&current.plan,ORIGINAL,CEILING)?;
            need(matches!(l.read(&id),Err(lab_artifacts::Error::Missing)),"Successor plan already present")?;
            let artifacts=a.prepare_publication_epoch_v2(&current.artifacts.plan,&next.artifacts.plan(&id)).map_err(storage)?;
            let provider_private=p.prepare_publication_epoch_v2(&current.provider_private.plan,&next.provider_private.plan(&id)).map_err(storage)?;
            let legacy_private=l.prepare_preparation_name_expansion_v3(&current.legacy_private.plan,&next.legacy_private.plan).map_err(storage)?;
            let bootstrap=ArchiveBootstrap{schema_version:1,store:expected.clone(),previous_plan_sha256:ORIGINAL.into(),successor_plan_sha256:id,
                new_file_ceiling:CEILING,artifacts_predecessor_sha256:artifacts.predecessor_sha256.clone(),
                provider_predecessor_sha256:provider_private.predecessor_sha256.clone(),
                archive_predecessor_identity_sha256:legacy_private.predecessor_stable_identity_sha256.clone(),
                archive_successor_sha256:sagrada_lab::sha256(&legacy_private.journal_bytes),preparation_charged:charged()};
            ticket(&bootstrap)?;need(legacy_private.predecessor_sha256==ARCHIVE,"Different complete original archive")?;
            gate(&c,expected)?;seal(&path)?;
            Ok(PreparedArchiveExpansion{bootstrap,new_plan_bytes:bytes,artifacts,provider_private,legacy_private})
        }
        pub fn bootstrap_ohio_1477_archive_names(e:&crate::replacement_storage::PausedDiskEnrollment,t:&ArchiveBootstrap)->Result<(ArtifactRef,String),LabError>{
            ticket(t)?;
            Self::bootstrap_archive_names_guarded(&e.database,t,gate,ohio_1427_stopped_reader,seal,|_|{let(a,p,l)=crate::replacement_storage::archive_name_recovery_roots(e)?;
                    l.selected_embedded_epoch(ARCHIVE,&t.archive_successor_sha256,592).map_err(storage)?;
                    Ok((a,p,l))},
                |l,r|{objects(l)?;Ok((r,l.partitioned_publication_marker_sha256().map_err(storage)?))})
        }
    }
}
