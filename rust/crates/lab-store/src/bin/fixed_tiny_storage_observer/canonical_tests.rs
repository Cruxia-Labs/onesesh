use super::*;
use serde_json::json;
use std::{fs,io::Write,os::unix::fs::{OpenOptionsExt,PermissionsExt}};
fn selection()->Selection {Selection{database_path:format!("{PREFIX}/lab/lab.db"),
    artifacts_path:format!("{PREFIX}/lab/lab.db.artifacts"),
    provider_private_path:format!("{PREFIX}/lab/lab.db.provider-private"),
    legacy_private_path:format!("{PREFIX}/lab/lab.db.legacy-private"),database_profile_sha256:"a".repeat(64)}}
#[test]
fn installed_selection_is_closed_bounded_and_nonoverlapping() {
    selection().validate().unwrap();
    for path in ["/etc/shadow","/srv/research-lab-private","/srv/research-lab-private/a/../b",
        "/srv/research-lab-private//x","/srv/research-lab-private/x/","/srv/research-lab-private/./x"] {
        let mut s=selection();s.database_path=path.into();assert!(s.validate().is_err(),"{path}");
    }
    let mut s=selection();s.artifacts_path=s.legacy_private_path.clone();assert!(s.validate().is_err());
    let mut s=selection();s.provider_private_path=format!("{}/nested",s.artifacts_path);assert!(s.validate().is_err());
    let base=json!({"database_path":selection().database_path,"artifacts_path":selection().artifacts_path,
        "provider_private_path":selection().provider_private_path,"legacy_private_path":selection().legacy_private_path,
        "database_profile_sha256":"a".repeat(64),"status":"qualified"});
    assert!(serde_json::from_value::<Selection>(base).is_err());
}
#[test]
fn header_measures_only_file_geometry_and_refuses_other_journal_or_page_size() {
    let t=tempfile::tempdir().unwrap(); let path=t.path().join("header");
    let mut f=fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(path).unwrap();
    let mut raw=vec![0;4096];raw[..16].copy_from_slice(b"SQLite format 3\0");
    raw[16..18].copy_from_slice(&4096u16.to_be_bytes());raw[18]=2;raw[19]=2;raw[31]=1;
    f.write_all(&raw).unwrap();assert_eq!(database_header(&f,4096).unwrap(),(4096,1));
    assert!(database_header(&f,8192).is_err());
    f.write_all_at(&[1],18).unwrap();assert!(database_header(&f,4096).is_err());
}

fn generated_fixture(path:&Path,generation:&str)->(lab_store::Store,Selection,lab_store::canonical_storage::CanonicalStorageStatusV1) {
    let mut store=lab_store::Store::create(&path,generation).unwrap();
    store.execute(&lab_core::Envelope{schema_version:2,command_id:"pause".into(),expected_head:None,
        preconditions:std::collections::BTreeMap::from([("lab:control".into(),
            store.entity("lab:control").unwrap().map_or(0,|entity|entity.version))]),
        command_type:"lab.pause".into(),payload:json!({"paused":true})}).unwrap();
    let info=store.info().unwrap();
    let db=store.install_database_capacity(&Profile{schema_version:1,profile:lab_store::database_capacity::PROFILE.into(),
        authority_generation:generation.into(),expected_head:info.head,page_size:4096,
        ordinary_max_pages:4096,hard_max_pages:8192}).unwrap();
    let selected=Selection{database_path:path.display().to_string(),
        artifacts_path:store.artifacts().root().display().to_string(),
        provider_private_path:format!("{}.provider-private",path.display()),
        legacy_private_path:format!("{}.legacy-private",path.display()),database_profile_sha256:db.profile_sha256};
    let provider=lab_artifacts::ArtifactStore::open(Path::new(&selected.provider_private_path)).unwrap();
    let legacy=lab_artifacts::ArchiveStore::open(Path::new(&selected.legacy_private_path)).unwrap();
    use lab_store::canonical_storage::{RootAllocation,LegacyRootAllocation,RootPublicationLimits};
    use lab_artifacts::{PublicationLimits,PartitionedPublicationPlanV2};
    let limits=|b,n|PublicationLimits{maximum_payload_bytes:b,maximum_files:n};
    let allocation=|identity|RootAllocation{identity,baseline_ceiling:limits(1048576,64),
        preparation_growth:limits(65536,32),old_collection_growth:limits(65536,32),new_lifecycle_growth:limits(65536,32)};
    let plan=CanonicalStoragePlanV1{schema_version:1,profile:lab_store::canonical_storage::PROFILE.into(),
        generation:generation.into(),existing_host_policy_sha256:"a".repeat(64),
        artifacts:allocation(store.artifacts().root_identity().unwrap()),provider_private:allocation(provider.root_identity().unwrap()),
        legacy_private:LegacyRootAllocation{identity:legacy.root_identity().unwrap(),plan:PartitionedPublicationPlanV2{
            allocation_identity_sha256:"b".repeat(64),baseline_ceiling:limits(1048576,64),preparation_growth:limits(65536,32),
            old_collection_growth:limits(65536,32),new_lifecycle_growth:limits(65536,32)}},
        maximum_tiny_allocations:1,tiny_per_execution:RootPublicationLimits{
            artifacts:limits(8192,8),provider_private:limits(0,0),legacy_private:limits(0,0)}};
    let installed=store.install_canonical_storage_guards_v1(&store.info().unwrap(),&plan).unwrap();
    (store,selected,installed)
}

/// Run only inside an explicitly disposable Linux root environment. Creates
/// generated fixtures beneath the real selected prefix; no host fixture inputs.
#[test]
#[ignore = "requires explicit disposable Linux root filesystem"]
fn actual_three_guards_and_database_are_acquired_without_repair_or_mutation() {
    assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(std::env::var("ONESESH_COLLECTOR_DISPOSABLE_ROOT_TEST").unwrap(),"1");
    fs::create_dir_all(PREFIX).unwrap();
    let temp=tempfile::Builder::new().prefix("collector-fixture-").tempdir_in(PREFIX).unwrap();
    fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o700)).unwrap();
    let path=temp.path().join("lab.db"); let generation="collector-source-fixture";
    let (store,mut selected,installed)=generated_fixture(&path,generation);
    let before=store.info().unwrap(); let old_db=fs::read(&path).unwrap();
    let guard_paths=[&selected.artifacts_path,&selected.provider_private_path,&selected.legacy_private_path]
        .map(|p|Path::new(p).join(".sagrada-publication-allowance-v2"));
    let old=guard_paths.each_ref().map(|p|fs::read(p).unwrap());
    let observed=acquire(&selected,0,generation).unwrap();
    // Shared decoder must preserve the actual producer's wire, not a fixture-only schema.
    let wire=lab_core::canonical_record_bytes(&serde_json::to_value(&observed).unwrap()).unwrap();
    assert_eq!(serde_json::from_slice::<Observation>(&wire).unwrap(),observed);
    assert_eq!(observed.canonical_plan_sha256,installed.plan_sha256);
    assert_eq!(observed.roots[0].status,installed.artifacts);
    assert_eq!(observed.roots[1].status,installed.provider_private);
    assert_eq!(observed.roots[2].status,installed.legacy_private);
    assert!(!observed.operationally_qualified && !observed.physical_capacity_reserved);
    assert_eq!(observed.database.current_logical_page_count,None);
    assert!(!observed.database.connection_settings_verified);
    assert_eq!(store.info().unwrap(),before);assert_eq!(fs::read(&path).unwrap(),old_db);
    assert_eq!(guard_paths.each_ref().map(|p|fs::read(p).unwrap()),old);
    selected.database_profile_sha256="f".repeat(64);assert!(acquire(&selected,0,generation).is_err());
    selected.database_profile_sha256=observed.database.profile_sha256;
    let marker=&guard_paths[0];let missing=marker.with_extension("fixture-missing");fs::rename(marker,&missing).unwrap();
    assert!(acquire(&selected,0,generation).is_err());assert!(!marker.exists());fs::rename(missing,marker).unwrap();
    let control=Path::new(&format!("{}.database-capacity-v1",path.display())).to_path_buf();
    drop(store);fs::set_permissions(control,fs::Permissions::from_mode(0o700)).unwrap();
}

const KERNEL_ENV:&str="ONESESH_COLLECTOR_READ_SEARCH_KERNEL_TEST";
const CHILD_ENV:&str="ONESESH_COLLECTOR_READ_SEARCH_CHILD";
const FIXTURE_UID:u32=11001;
const FIXTURE_GENERATION:&str="collector-cross-uid-fixture";
#[repr(C)]
struct CapHeader {version:u32,pid:i32}
#[repr(C)]
#[derive(Clone,Copy)]
struct CapData {effective:u32,permitted:u32,inheritable:u32}
fn capset_only(bits:u32)->io::Result<()> {
    let header=CapHeader{version:0x2008_0522,pid:0};
    let data=[CapData{effective:bits,permitted:bits,inheritable:bits},CapData{effective:0,permitted:0,inheritable:0}];
    if unsafe{libc::syscall(libc::SYS_capset,&header as *const CapHeader,data.as_ptr())}!=0 {
        return Err(io::Error::last_os_error())
    }
    Ok(())
}
fn prctl(op:i32,arg2:libc::c_ulong,arg3:libc::c_ulong)->io::Result<()> {
    if unsafe{libc::prctl(op,arg2,arg3,0 as libc::c_ulong,0 as libc::c_ulong)}!=0 {
        return Err(io::Error::last_os_error())
    }
    Ok(())
}
fn status_field<'a>(text:&'a str,key:&str)->&'a str {
    text.lines().find_map(|line|line.strip_prefix(key)).unwrap().trim()
}
fn verify_caps(expected:u64) {
    let status=fs::read_to_string("/proc/self/status").unwrap();
    for field in ["CapEff:","CapPrm:","CapInh:","CapAmb:","CapBnd:"] {
        assert_eq!(u64::from_str_radix(status_field(&status,field),16).unwrap(),expected,"{field}");
    }
    assert_eq!(status_field(&status,"NoNewPrivs:"),"1");
}
fn write_private(path:&Path,raw:&[u8]) {
    let mut f=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).unwrap();
    f.write_all(raw).unwrap();
}
fn selected_value(s:&Selection)->serde_json::Value {
    json!({"database_path":s.database_path,"artifacts_path":s.artifacts_path,
        "provider_private_path":s.provider_private_path,"legacy_private_path":s.legacy_private_path,
        "database_profile_sha256":s.database_profile_sha256})
}
fn generated_snapshot(root:&Path)->std::collections::BTreeMap<String,(String,u32,u32,u32)> {
    fn walk(root:&Path,path:&Path,out:&mut std::collections::BTreeMap<String,(String,u32,u32,u32)>,total:&mut usize) {
        let m=fs::symlink_metadata(path).unwrap();assert!(!m.file_type().is_symlink());
        assert!(out.len()<128);
        let value=if m.is_dir() {"directory".into()} else {
            assert!(m.is_file() && m.len()<=32*1024*1024);
            let raw=fs::read(path).unwrap();*total+=raw.len();assert!(*total<=64*1024*1024);
            sagrada_lab::sha256(&raw)
        };
        out.insert(path.strip_prefix(root).unwrap().display().to_string(),(value,m.uid(),m.gid(),m.mode()));
        if m.is_dir() {for entry in fs::read_dir(path).unwrap(){walk(root,&entry.unwrap().path(),out,total)}}
    }
    let mut out=std::collections::BTreeMap::new();walk(root,root,&mut out,&mut 0);out
}
fn fixture_cleanup(path:&Path) {
    let m=fs::symlink_metadata(path).unwrap();
    if m.is_dir() {
        fs::set_permissions(path,fs::Permissions::from_mode(0o700)).unwrap();
        for entry in fs::read_dir(path).unwrap() {
            let p=entry.unwrap().path();fixture_cleanup(&p);
            if p.is_dir(){fs::remove_dir(p).unwrap()}else{fs::remove_file(p).unwrap()}
        }
    }
}
fn run_kernel_child(mode:&str,base:&Path,selected:Option<&Selection>,last_cap:u32) {
    use std::{os::unix::process::CommandExt,process::Command};
    let executable=File::open(std::env::current_exe().unwrap()).unwrap();
    let fd=executable.as_raw_fd();
    let mut command=Command::new(format!("/proc/self/fd/{fd}"));
    command.args(["--exact","canonical::tests::alternate_uid_read_search_kernel","--ignored","--test-threads=1","--nocapture"])
        .env_clear().env(KERNEL_ENV,"1").env(CHILD_ENV,mode)
        .env("ONESESH_COLLECTOR_FIXTURE_ROOT",base)
        .env("ONESESH_COLLECTOR_PARENT_MOUNT_NS",fs::read_link("/proc/self/ns/mnt").unwrap());
    if let Some(s)=selected {command.env("ONESESH_COLLECTOR_GENERATED_SELECTION",
        String::from_utf8(lab_core::canonical_record_bytes(&selected_value(s)).unwrap()).unwrap());}
    let low_uid=mode=="prepare" || mode=="cleanup";
    let bits=if mode=="observe"{4}else{0};
    // This changes only the fresh child. No production code accepts these modes.
    unsafe {command.pre_exec(move||{
        if libc::fcntl(fd,libc::F_SETFD,0)<0{return Err(io::Error::last_os_error())}
        if libc::setgroups(0,std::ptr::null())!=0{return Err(io::Error::last_os_error())}
        prctl(libc::PR_CAP_AMBIENT,libc::PR_CAP_AMBIENT_CLEAR_ALL as _,0)?;
        // SETPCAP remains effective until the final capset; remove every other
        // future-exec capability from the bounding set, including SETPCAP itself.
        for cap in 0..=last_cap {if !(bits==4 && cap==2){prctl(libc::PR_CAPBSET_DROP,cap as _,0)?;}}
        prctl(libc::PR_SET_NO_NEW_PRIVS,1,0)?;
        if low_uid {
            if libc::setgid(FIXTURE_UID)!=0 || libc::setuid(FIXTURE_UID)!=0{return Err(io::Error::last_os_error())}
        }
        capset_only(bits)?;
        if bits!=0 {prctl(libc::PR_CAP_AMBIENT,libc::PR_CAP_AMBIENT_RAISE as _,2)?;}
        Ok(())
    });}
    let result=command.output().unwrap();
    assert!(result.stdout.len()+result.stderr.len()<=65536);
    assert!(result.status.success(),"kernel child {mode} failed\n{}\n{}",
        String::from_utf8_lossy(&result.stdout),String::from_utf8_lossy(&result.stderr));
    let stdout=String::from_utf8(result.stdout).unwrap();
    assert!(stdout.contains("1 passed; 0 failed"),"child did not execute the exact test");
    println!("kernel-child-{mode}: {}",stdout.trim());
}

/// Explicit kernel acquisition test; no systemd or live host is operated here.
/// Parent setup caps are removed from each child and never counted as observer caps.
#[test]
#[ignore = "requires disposable Linux root with CHOWN, SETUID, SETGID, SETPCAP, DAC_READ_SEARCH"]
fn alternate_uid_read_search_kernel() {
    assert_eq!(std::env::var(KERNEL_ENV).unwrap(),"1");
    if let Ok(mode)=std::env::var(CHILD_ENV) {
        let base=Path::new(&std::env::var("ONESESH_COLLECTOR_FIXTURE_ROOT").unwrap()).to_path_buf();
        assert!(base.starts_with(PREFIX) && base.file_name().unwrap().to_str().unwrap().starts_with("collector-kernel-"));
        let data=base.join("data");
        assert_eq!(fs::read_link("/proc/self/ns/mnt").unwrap().as_os_str(),
            std::ffi::OsStr::new(&std::env::var("ONESESH_COLLECTOR_PARENT_MOUNT_NS").unwrap()));
        if mode=="prepare" || mode=="cleanup" {
            assert_eq!(unsafe{libc::geteuid()},FIXTURE_UID);verify_caps(0);
            if mode=="cleanup"{fixture_cleanup(&data);return}
            let (store,selection,_)=generated_fixture(&data.join("lab.db"),FIXTURE_GENERATION);
            drop(store);
            write_private(&data.join("selection.json"),&lab_core::canonical_record_bytes(&selected_value(&selection)).unwrap());
            return
        }
        assert_eq!(unsafe{libc::geteuid()},0);
        let raw=std::env::var("ONESESH_COLLECTOR_GENERATED_SELECTION").unwrap();assert!(raw.len()<=8192);
        let selected:Selection=parse(raw.as_bytes()).unwrap();
        if mode=="zero" {
            verify_caps(0);
            assert_eq!(acquire(&selected,FIXTURE_UID,FIXTURE_GENERATION).err().unwrap().kind(),io::ErrorKind::PermissionDenied);
            return
        }
        assert_eq!(mode,"observe");verify_caps(4);
        let before=generated_snapshot(&data);
        let observed=acquire(&selected,FIXTURE_UID,FIXTURE_GENERATION).unwrap();
        assert_eq!(observed.database.profile_sha256,selected.database_profile_sha256);
        assert!(!observed.physical_capacity_reserved && !observed.operationally_qualified);
        for truncate in [false,true] {
            let failure=fs::OpenOptions::new().write(true).truncate(truncate).open(&selected.database_path).err().unwrap();
            assert_eq!(failure.kind(),io::ErrorKind::PermissionDenied);
        }
        assert_eq!(fs::OpenOptions::new().write(true).create_new(true).open(data.join("must-not-create")).err().unwrap().kind(),
            io::ErrorKind::PermissionDenied);
        assert!(fs::rename(&selected.database_path,data.join("must-not-rename")).is_err());
        assert!(fs::set_permissions(&selected.database_path,fs::Permissions::from_mode(0o666)).is_err());
        let mut changed=selected.clone();changed.database_profile_sha256="f".repeat(64);
        assert!(acquire(&changed,FIXTURE_UID,FIXTURE_GENERATION).is_err());
        for leaf in ["wrong-owner","mutable"] {
            let mut changed=selected.clone();changed.artifacts_path=base.join(leaf).display().to_string();
            assert!(acquire(&changed,FIXTURE_UID,FIXTURE_GENERATION).is_err());
        }
        assert_eq!(generated_snapshot(&data),before);
        return
    }
    assert_eq!(unsafe{libc::geteuid()},0);
    let before=fs::read_to_string("/proc/self/status").unwrap();
    for field in ["CapEff:","CapPrm:","CapBnd:"] {
        assert_eq!(u64::from_str_radix(status_field(&before,field),16).unwrap(),0x1c5,
            "fixture setup needs exactly CHOWN/READ_SEARCH/SETGID/SETUID/SETPCAP: {field}");
    }
    for field in ["CapInh:","CapAmb:"] {
        assert_eq!(u64::from_str_radix(status_field(&before,field),16).unwrap(),0,"fixture setup {field}");
    }
    let last_cap:u32=fs::read_to_string("/proc/sys/kernel/cap_last_cap").unwrap().trim().parse().unwrap();
    assert!(last_cap<64);
    // The runner supplies a fresh disposable tmpfs at this exact prefix. Do
    // not change the mode of an existing production-looking directory here.
    let prefix=fs::metadata(PREFIX).unwrap();
    assert_eq!((prefix.uid(),prefix.mode()&0o7777),(0,0o711));
    for ancestor in Path::new(PREFIX).ancestors().skip(1) {
        let m=fs::metadata(ancestor).unwrap();
        assert!(m.is_dir() && m.uid()==0 && m.mode()&0o001!=0 && m.mode()&0o022==0);
    }
    let temp=tempfile::Builder::new().prefix("collector-kernel-").tempdir_in(PREFIX).unwrap();
    fs::set_permissions(temp.path(),fs::Permissions::from_mode(0o711)).unwrap();
    for (leaf,mode,owner) in [("data",0o700,FIXTURE_UID),("wrong-owner",0o700,0),("mutable",0o777,FIXTURE_UID)] {
        let p=temp.path().join(leaf);fs::create_dir(&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(mode)).unwrap();
        let c=CString::new(p.as_os_str().as_encoded_bytes()).unwrap();
        assert_eq!(unsafe{libc::chown(c.as_ptr(),owner,owner)},0);
    }
    run_kernel_child("prepare",temp.path(),None,last_cap);
    let raw=fs::read(temp.path().join("data/selection.json")).unwrap();assert!(raw.len()<=8192);
    let selected:Selection=parse(&raw).unwrap();let input=generated_snapshot(&temp.path().join("data"));
    run_kernel_child("zero",temp.path(),Some(&selected),last_cap);
    run_kernel_child("observe",temp.path(),Some(&selected),last_cap);
    assert_eq!(generated_snapshot(&temp.path().join("data")),input);
    run_kernel_child("cleanup",temp.path(),None,last_cap);
    // Only generated fixture cleanup: parent owns the containing directory and
    // can remove these now-empty child-owned directories without write bypass.
    let after=fs::read_to_string("/proc/self/status").unwrap();
    for field in ["CapEff:","CapPrm:","CapInh:","CapBnd:","CapAmb:","NoNewPrivs:","Uid:","Gid:","Groups:"] {
        assert_eq!(status_field(&before,field),status_field(&after,field),"parent {field} changed");
    }
    temp.close().unwrap();
}
