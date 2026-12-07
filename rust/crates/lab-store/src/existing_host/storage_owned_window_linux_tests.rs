//! Explicit disposable installed-child custody drill. Collector bytes are
//! synthetic validator inputs; no root socket/systemd/worker qualification.
use super::*;
use base64::{engine::general_purpose::STANDARD,Engine};
use serde_json::{json,Value};
use std::{fs,io::{Read,Write,BufRead},os::{fd::AsRawFd,unix::{fs::{MetadataExt,PermissionsExt,OpenOptionsExt},process::CommandExt}},path::{Path,PathBuf},process::{Command,Stdio},time::{Duration,Instant,SystemTime,UNIX_EPOCH}};
use crate::existing_host::{physical_capacity as geometry,qualified_window_selection::ExpectedWindowSelection};
fn now()->u64{SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs()}
fn location(p:&Path)->geometry::Location {
    let f=fs::File::open(p).unwrap();let m=f.metadata().unwrap();
    let info=fs::read_to_string(format!("/proc/thread-self/fdinfo/{}",f.as_raw_fd())).unwrap();
    let mount=info.lines().find_map(|l|l.strip_prefix("mnt_id:\t")).unwrap().parse().unwrap();
    geometry::Location {device:m.dev(),inode:m.ino(),mount_id:mount}
}
fn original(r:&ObservedResponse,role:&str)->Value{
    serde_json::from_slice(&STANDARD.decode(&r.originals[role].body_base64).unwrap()).unwrap()
}
fn put(r:&mut ObservedResponse,role:&str,v:Value){
    let raw=record(&v).unwrap();r.originals.insert(role.into(),crate::tiny_host_observer::Original{
        bytes:raw.len()as u64,sha256:sagrada_lab::sha256(&raw),body_base64:STANDARD.encode(raw)});
}
fn limits(b:u64,n:u64)->lab_artifacts::PublicationLimits{lab_artifacts::PublicationLimits{maximum_payload_bytes:b,maximum_files:n}}
fn setup()->(tempfile::TempDir,Store,PreparedStorageAcquisitionV3,ExpectedWindowSelection,PathBuf){
    let temp=tempfile::tempdir().unwrap();fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o700)).unwrap();
    let image_sha=std::env::var("ONESESH_OWNED_WINDOW_IMAGE").unwrap();
    let boot=fs::read_to_string("/proc/sys/kernel/random/boot_id").unwrap().trim().to_owned();
    let image=Arc::new(crate::held_self_image::HeldSelfImage::inspect(&image_sha,&boot).unwrap());
    let fact=image.fact();let mut f=super::tests::fixture_version(5);
    let generation=f.config.geometry.generation.clone();
    let db=temp.path().join("lab.db");let mut store=Store::create(&db,&generation).unwrap();
    store.execute(&Envelope{schema_version:2,command_id:"owned-pause".into(),expected_head:None,
        preconditions:std::collections::BTreeMap::from([("lab:control".into(),store.entity("lab:control").unwrap().map_or(0,|e|e.version))]),
        command_type:"lab.pause".into(),payload:json!({"paused":true})}).unwrap();
    let db_profile=crate::database_capacity::Profile {schema_version:1,profile:crate::database_capacity::PROFILE.into(),
        authority_generation:generation.clone(),expected_head:store.info().unwrap().head,page_size:4096,
        ordinary_max_pages:4096,hard_max_pages:8192};
    let db_status=store.install_database_capacity(&db_profile).unwrap();
    let provider=lab_artifacts::ArtifactStore::open(&PathBuf::from(format!("{}.provider-private",db.display()))).unwrap();
    let legacy=lab_artifacts::ArchiveStore::open(&PathBuf::from(format!("{}.legacy-private",db.display()))).unwrap();
    let workspace=temp.path().join("workspace");fs::create_dir(&workspace).unwrap();fs::set_permissions(&workspace,fs::Permissions::from_mode(0o700)).unwrap();
    let slots=crate::provider_workspace::Capacity::prepare_empty_journal(&workspace).unwrap();
    let backing=temp.path().join("selected-unmeasured-journal-backing");fs::write(&backing,b"selected only; physical journal unavailable").unwrap();
    let root=|path:&Path,identity|geometry::RootGeometry {mount_id:location(path).mount_id,
        allocation:crate::canonical_storage::RootAllocation {identity,baseline_ceiling:limits(1048576,128),
            preparation_growth:limits(1048576,128),old_collection_growth:limits(65536,32),new_lifecycle_growth:limits(65536,32)}};
    let p=&mut f.config.geometry;p.installed_daemon_sha256=image_sha.clone();p.boot_id=boot.clone();
    p.valid_from_unix_seconds=now()-1;p.valid_until_unix_seconds=now()+120;
    p.primary.root=location(temp.path());p.database.location=location(&db);p.database.profile=db_profile;
    p.artifacts=root(store.artifacts().root(),store.artifacts().root_identity().unwrap());
    p.provider_private=root(provider.root(),provider.root_identity().unwrap());
    p.legacy_private=root(legacy.root(),legacy.root_identity().unwrap());
    p.provider_workspaces.root=location(&workspace);p.provider_workspaces.slot_journal=slots;
    p.worker_journal.backing=location(&backing);
    // Selection geometry for unavailable journal volume is synthetic, never a measurement.
    p.worker_journal.volume.root.device=p.primary.root.device+100;
    p.worker_journal.volume.root.mount_id=p.primary.root.mount_id+100;
    p.bounds().unwrap();
    f.client.boot_id=boot.clone();f.response.boot_id=boot.clone();
    f.config.legacy.channel_enrollment_sha256=sagrada_lab::sha256(&record(&f.client).unwrap());
    f.config.legacy.storage.baseline_ceiling=p.legacy_private.allocation.baseline_ceiling;
    f.config.legacy.storage.preparation_growth=p.legacy_private.allocation.preparation_growth;
    f.config.legacy.storage.old_collection_growth=p.legacy_private.allocation.old_collection_growth;
    f.config.legacy.storage.new_lifecycle_growth=p.legacy_private.allocation.new_lifecycle_growth;
    f.config.legacy.reserved_baseline_preparation_collection_bytes=1048576*2+65536;
    f.config.legacy.new_lifecycle_capacity_bytes=65536;
    f.policy.valid_from_unix_seconds=p.valid_from_unix_seconds;f.policy.valid_until_unix_seconds=p.valid_until_unix_seconds;
    f.policy.authorized_host_until_unix_seconds=p.valid_until_unix_seconds+30;
    f.policy.proof_publication_partition_bytes=f.config.legacy.reserved_baseline_preparation_collection_bytes;
    f.policy.retention_allocation_bytes=f.policy.proof_publication_partition_bytes+65536;
    f.policy.storage_v2=Some(f.config.storage_binding().unwrap());
    let policy_bytes=record(&f.policy).unwrap();let policy_sha=sagrada_lab::sha256(&policy_bytes);
    let p=&f.config.geometry;
    let plan=crate::canonical_storage::CanonicalStoragePlanV1 {schema_version:1,profile:crate::canonical_storage::PROFILE.into(),
        generation:generation.clone(),existing_host_policy_sha256:policy_sha.clone(),artifacts:p.artifacts.allocation.clone(),provider_private:p.provider_private.allocation.clone(),
        legacy_private:crate::canonical_storage::LegacyRootAllocation{identity:p.legacy_private.allocation.identity,plan:f.config.legacy.storage.clone()},
        maximum_tiny_allocations:1,tiny_per_execution:crate::canonical_storage::RootPublicationLimits{artifacts:limits(8192,8),provider_private:limits(0,0),legacy_private:limits(0,0)}};
    let tip=store.info().unwrap();store.install_canonical_storage_guards_v1(&tip,&plan).unwrap();
    // Test-owned policy bytes only; no enrollment, permission or source-history import.
    store.private_archives.put_with_partitioned_allowance(&policy_bytes,&plan.legacy_private.plan).unwrap();
    crate::provider_workspace::Capacity::install_empty(&workspace,p).unwrap();
    let capacity=crate::provider_workspace::Capacity::load_selected(&workspace,p).unwrap();
    f.command.payload=json!({"policy_sha256":policy_sha});
    f.response.command_request_sha256=request_hash(&f.command).unwrap();
    let snapshot=store.prepare_existing_host_storage_inspection_v3(&f.command).unwrap();
    let status=store.canonical_storage_status().unwrap();
    let mut canonical=original(&f.response,"canonical_storage");let o=&mut canonical["observation"];
    o["canonical_plan"]=serde_json::to_value(&plan).unwrap();o["canonical_plan_sha256"]=json!(status.plan_sha256);
    for (i,(path,pool)) in [(store.artifacts().root(),&status.artifacts),(provider.root(),&status.provider_private),(legacy.root(),&status.legacy_private)].into_iter().enumerate(){
        o["roots"][i]["location"]=serde_json::to_value(location(path)).unwrap();o["roots"][i]["status"]=serde_json::to_value(pool).unwrap();
    }
    o["database"]["profile_sha256"]=json!(db_status.profile_sha256);o["database"]["profile"]=serde_json::to_value(&p.database.profile).unwrap();
    o["database"]["limits"]=serde_json::to_value(p.database.profile.limits().unwrap()).unwrap();
    let dbmeta=fs::metadata(&db).unwrap();
    o["database"]["database"]=json!({"location":location(&db),"logical_file_bytes":dbmeta.len(),"allocated_bytes":dbmeta.blocks()*512});
    o["database"]["header_page_size"]=json!(4096);
    // Collector side remains synthetic, including manager attribution. The held
    // caller image and subsequent Store captures are real independent guards.
    let mut peer=original(&f.response,"coordinator_peer");peer["pid"]=json!(fact.pid);peer["uid"]=json!(fact.uid);peer["gid"]=json!(fact.gid);
    peer["manager"]["MainPID"]=json!(fact.pid.to_string());peer["installed_executable"]=json!({"path":fact.installed_path,
        "sha256":fact.sha256,"bytes":fact.bytes,"device":fact.device,"inode":fact.inode});put(&mut f.response,"coordinator_peer",peer);
    let mut native=original(&f.response,"physical_journal");native["canonical_storage"]=canonical.clone();
    put(&mut f.response,"canonical_storage",canonical);put(&mut f.response,"physical_journal",native);
    let observed_at=now();let geom=sagrada_lab::sha256(&record(p).unwrap());
    let mut window=crate::existing_host::operating_window_inspection::tests::fixture(&generation,&boot,&geom,&image_sha,observed_at);
    window["starts"]["valid_from_unix_seconds"]=json!(p.valid_from_unix_seconds);window["starts"]["valid_until_unix_seconds"]=json!(p.valid_until_unix_seconds);window["window_status"]=json!("current");
    let worker_image="sha256:affc6950dfad976bac62d3e00adf08e95dd852730932bf5628c0f1d11cdcf857";
    window["binding"]["worker_image_id"]=json!(worker_image);
    put(&mut f.response,"operating_window_inspection",window);
    let exe=format!("/opt/onesesh-tiny-host-v2/{}/supervisor.pyz","3".repeat(64));
    let mut files=serde_json::Map::new();let mut measured=serde_json::Map::new();
    for (i,path) in [exe.as_str(),"/etc/onesesh-tiny-host-v2.json","/etc/systemd/system/onesesh-tiny-host-v2.socket","/etc/systemd/system/onesesh-tiny-host-v2@.service","/etc/systemd/system/oneseshtiny.slice"].into_iter().enumerate(){
        files.insert(path.into(),json!({"sha256":"3".repeat(64),"bytes":32,"mode":"0444","uid":0,"gid":0}));
        measured.insert(path.into(),json!({"sha256":"3".repeat(64),"bytes":32,"device":9,"inode":100+i,"mode":0o444,"uid":0,"gid":0}));
    }
    let peer=original(&f.response,"coordinator_peer");
    let unit=peer["unit"]["path"].as_str().unwrap().strip_prefix("/etc/systemd/system/").unwrap();
    let uid=f.client.client_uid;let gid=f.client.client_gid;
    put(&mut f.response,"worker_manifest",json!({"schema_version":2,"profile":"fixed_worker_service_release_v2","access":"start-and-collect","daemon_uid":uid,"daemon_gid":gid,"coordinator_unit":unit,"image_id":worker_image,"supervisor_executable":exe,"files":files}));
    put(&mut f.response,"worker_files",json!({"profile":"protected_worker_package_files_v1","files":measured}));
    f.response.findings.service_package=crate::tiny_host_observer::Finding{status:crate::tiny_host_observer::FindingStatus::Matched,code:"protected_package_observed".into(),original_roles:vec!["worker_manifest".into(),"worker_files".into()]};
    f.response.findings.operating_window=crate::tiny_host_observer::Finding{status:crate::tiny_host_observer::FindingStatus::Matched,code:"installed_window_inspected".into(),original_roles:vec!["operating_window_inspection".into()]};
    let source=crate::tiny_host_observer::owned_window_test_support::validated(&f.client,&f.response).unwrap();
    let mut prepared=prepare(&f.command,&generation,&policy_sha,&f.policy,&status,&f.config,source,record(&f.client).unwrap(),Some(image)).unwrap();
    prepared.physical_deadline=Some(snapshot.physical_before.deadline());prepared.physical_before=Some(snapshot.physical_before);
    prepared.workspace=Some(physical_acquisition::capture_workspace(&capacity,p).unwrap());
    // This production finalizer alone creates the owned typed capture interval.
    let prepared=store.finalize_storage_physical_inspection(prepared).unwrap();
    let expected=ExpectedWindowSelection {binding:core::operating_window::Binding{schema_version:1,profile:core::operating_window::PROFILE.into(),
        generation,window_id:"generated-window".into(),manifest_sha256:"5".repeat(64),maximum_new_worker_starts:1,
        valid_from_unix_seconds:p.valid_from_unix_seconds,valid_until_unix_seconds:p.valid_until_unix_seconds},
        boot_id:boot,geometry_sha256:geom,installed_daemon_sha256:image_sha,worker_release_sha256:"3".repeat(64),worker_image_id:worker_image.into()};
    (temp,store,prepared,expected,workspace)
}
#[test]
#[ignore="explicit installed UID11001 child of disposable owned-window root drill"]
fn owned_window_installed_child(){
    assert_eq!(std::env::var("ONESESH_OWNED_WINDOW_CHILD").as_deref(),Ok("1"));
    assert_eq!(unsafe{libc::geteuid()},11001);assert_eq!(unsafe{libc::getegid()},11001);
    let status=fs::read_to_string("/proc/self/status").unwrap();
    for key in ["CapInh","CapPrm","CapEff","CapBnd","CapAmb"] {assert!(status.lines().any(|l|l==format!("{key}:\t0000000000000000")));}
    assert!(status.lines().any(|l|l=="NoNewPrivs:\t1"));
    let phase=std::env::var("ONESESH_OWNED_WINDOW_PHASE").unwrap();
    let (_temp,store,prepared,expected,workspace)=setup();let before=store.info().unwrap();
    let owned=prepared.select_owned_window(expected).unwrap();owned.check_current().unwrap();
    assert!(!owned.observed_unknown_scope().is_empty());assert!(!owned.remaining_closure().is_empty());
    println!("OWNED_WINDOW_HELD");std::io::stdout().flush().unwrap();
    let mut signal=[0u8;1];std::io::stdin().read_exact(&mut signal).unwrap();
    match phase.as_str(){
        "positive"=>owned.check_current().unwrap(),
        "deadline"=>{std::thread::sleep(Duration::from_secs(31));assert!(owned.check_current().is_err());},
        "workspace"=>{let old=workspace.with_extension("old");fs::rename(&workspace,&old).unwrap();fs::create_dir(&workspace).unwrap();fs::set_permissions(&workspace,fs::Permissions::from_mode(0o700)).unwrap();assert!(owned.check_current().is_err());},
        "image"=>assert!(owned.check_current().is_err()),_=>panic!("phase")}
    assert_eq!(store.info().unwrap(),before);store.verify().unwrap();
}
#[test]
#[ignore="requires explicit disposable root container and installed generated executable"]
fn owned_window_root_drill(){
    assert_eq!(unsafe{libc::geteuid()},0);assert_eq!(std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref(),Ok("1"));
    assert!(Path::new("/root-drill").is_dir());
    let raw=fs::read("/proc/self/exe").unwrap();assert!(raw.len()<=128*1024*1024);let sha=sagrada_lab::sha256(&raw);
    let dir=PathBuf::from(format!("/opt/research-lab-rust/sha256-{sha}"));fs::create_dir_all(dir.parent().unwrap()).unwrap();fs::create_dir(&dir).unwrap();
    let installed=dir.join("labd");
    let publish=||{let mut f=fs::OpenOptions::new().create_new(true).write(true).mode(0o555).open(&installed).unwrap();f.write_all(&raw).unwrap();f.sync_all().unwrap();fs::set_permissions(&installed,fs::Permissions::from_mode(0o555)).unwrap();};
    publish();
    for phase in ["positive","deadline","workspace","image"]{
        let mut c=Command::new(&installed);c.args(["--exact","existing_host::storage_v3::owned_window_linux_tests::owned_window_installed_child","--ignored","--nocapture","--test-threads=1"])
            .env("ONESESH_OWNED_WINDOW_CHILD","1").env("ONESESH_OWNED_WINDOW_IMAGE",&sha).env("ONESESH_OWNED_WINDOW_PHASE",phase)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::inherit());
        unsafe{c.pre_exec(||{for cap in 0..64{if libc::prctl(libc::PR_CAPBSET_DROP,cap,0,0,0)!=0&&std::io::Error::last_os_error().raw_os_error()!=Some(libc::EINVAL){return Err(std::io::Error::last_os_error())}}
            if libc::setgroups(0,std::ptr::null())!=0||libc::setgid(11001)!=0||libc::setuid(11001)!=0||libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0)!=0{return Err(std::io::Error::last_os_error())}Ok(())});}
        let mut child=c.spawn().unwrap();let mut reader=std::io::BufReader::new(child.stdout.take().unwrap());let mut held=false;
        for _ in 0..32{let mut line=String::new();assert!(reader.read_line(&mut line).unwrap()>0);if line.contains("OWNED_WINDOW_HELD"){held=true;break}}
        assert!(held);if phase=="image"{fs::remove_file(&installed).unwrap();publish();}
        child.stdin.take().unwrap().write_all(b"x").unwrap();let mut tail=String::new();reader.read_to_string(&mut tail).unwrap();
        assert!(child.wait().unwrap().success(),"{phase}: {tail}");println!("owned-window custody {phase} passed; synthetic collector, no dispatch");
    }
    fs::remove_file(&installed).unwrap();fs::remove_dir(&dir).unwrap();
}
