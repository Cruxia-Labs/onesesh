//! Real filesystem/locking tests with generated geometry; no host admission.
use super::*;
use lab_artifacts::{PublicationLimits,RootIdentity};
use crate::{canonical_storage::RootAllocation,database_capacity,
    existing_host::physical_capacity::{self as geo,Volume,RootGeometry,DatabaseGeometry,ProviderWorkspaces,WorkerJournal,Space,FileEnvelope}};
use std::os::unix::fs::PermissionsExt;

fn fixture(count:u32)->(tempfile::TempDir,PathBuf,Profile){fixture_at(count,None)}
fn fixture_at(count:u32,parent:Option<&Path>)->(tempfile::TempDir,PathBuf,Profile){
    let temp=match parent {Some(p)=>tempfile::tempdir_in(p).unwrap(),None=>tempfile::tempdir().unwrap()};
    let base=if parent.is_some(){let p=temp.path().join("state");fs::create_dir(&p).unwrap();p}else{temp.path().into()};
    let root=base.join("work");
    fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    let loc=location(&directory(&root).unwrap()).unwrap();
    let slot_journal=Capacity::prepare_empty_journal(&root).unwrap();
    let l=|inode|Location{device:loc.device,mount_id:loc.mount_id,inode};
    let volume=|device,mount_id|Volume{root:Location{device,mount_id,inode:2},
        filesystem_uuid:"00000000-0000-4000-8000-000000000001".into(),allocation_unit_bytes:4096};
    let pool=PublicationLimits{maximum_payload_bytes:16384,maximum_files:4};
    let r=|inode|RootGeometry{mount_id:loc.mount_id,allocation:RootAllocation{
        identity:RootIdentity{device:loc.device,inode},baseline_ceiling:pool,
        preparation_growth:pool,old_collection_growth:pool,new_lifecycle_growth:pool}};
    let space=Space{bytes:1024*1024,inodes:16};
    let p=Profile{schema_version:1,profile:geo::PROFILE.into(),generation:"workspace-test".into(),
        installed_daemon_sha256:"d".repeat(64),boot_id:boot_id().unwrap(),
        valid_from_unix_seconds:1,valid_until_unix_seconds:4_000_000_000,primary:volume(loc.device,loc.mount_id),
        database:DatabaseGeometry{location:l(900001),profile:database_capacity::Profile{schema_version:1,
            profile:database_capacity::PROFILE.into(),authority_generation:"workspace-test".into(),
            expected_head:"a".repeat(64),page_size:4096,ordinary_max_pages:16,hard_max_pages:64}},
        artifacts:r(900002),provider_private:r(900003),legacy_private:r(900004),
        provider_workspaces:ProviderWorkspaces{root:loc,slot_journal,source_bound_profile:geo::PROVIDER_WORKSPACE_PROFILE.into(),
            adapter_release_sha256:"b".repeat(64),maximum_attempts:count,retired_archive:None},
        worker_journal:WorkerJournal{backing:l(900005),backing_bytes:512*1024*1024,
            initialized_extent_map_sha256:"c".repeat(64),volume:volume(loc.device+1,loc.mount_id+1),loop_number:7,loop_flags:4,
            workload:FileEnvelope{payload_bytes:1024*1024,regular_files:8,directories:2},filesystem_metadata:space,safety_slack:space},
        other_baseline:Space::default(),primary_metadata:space,primary_safety_slack:space,competing_writers:vec![]};
    p.bounds().unwrap();(temp,root,p)
}

#[test]
fn finite_slots_survive_restart_and_full_capacity_allows_retained_reads(){
    let (_t,root,p)=fixture(2);Capacity::install_empty(&root,&p).unwrap();
    let cap=Capacity::open(&root,&p).unwrap();let first="1".repeat(64);let second="2".repeat(64);
    cap.reserve(&p.generation,&first).unwrap();assert!(root.join(&first).is_dir());
    fs::write(root.join(&first).join("result"),b"original").unwrap();drop(cap);
    let cap=Capacity::open(&root,&p).unwrap();cap.reserve(&p.generation,&second).unwrap();
    let bytes=fs::read(root.join(JOURNAL)).unwrap();
    assert!(cap.reserve(&p.generation,&"3".repeat(64)).is_err());
    assert!(cap.reserve(&p.generation,&first).is_err());
    assert_eq!(bytes,fs::read(root.join(JOURNAL)).unwrap());cap.retained(&p.generation,&first).unwrap();
    assert_eq!(fs::read(root.join(first).join("result")).unwrap(),b"original");
}
#[test]
fn crash_after_durable_slot_before_mkdir_never_refunds_or_resends(){
    let (_t,root,p)=fixture(1);Capacity::install_empty(&root,&p).unwrap();
    let cap=Capacity::open(&root,&p).unwrap();let name="1".repeat(64);
    let mut lock=cap.lock().unwrap();lock.write_all(format!("{name}\n").as_bytes()).unwrap();lock.sync_all().unwrap();drop(lock);drop(cap);
    assert!(!root.join(&name).exists());let cap=Capacity::open(&root,&p).unwrap();
    cap.retained(&p.generation,&name).unwrap();
    assert!(cap.reserve(&p.generation,&name).is_err());assert!(cap.reserve(&p.generation,&"2".repeat(64)).is_err());
}
#[test]
fn installation_cannot_relabel_existing_work_or_reset_a_counter(){
    let (_t,root,p)=fixture(1);fs::write(root.join("retained"),b"keep").unwrap();
    assert!(Capacity::install_empty(&root,&p).is_err());assert_eq!(fs::metadata(root.join(JOURNAL)).unwrap().len(),0);
    fs::remove_file(root.join("retained")).unwrap();Capacity::install_empty(&root,&p).unwrap();
    assert!(Capacity::install_empty(&root,&p).is_err());
    let mut changed=p.clone();changed.provider_workspaces.maximum_attempts=2;
    assert!(Capacity::open(&root,&changed).is_err());
}

#[test]
fn selected_geometry_reopen_is_read_only_and_rejects_other_roots_profiles_or_headers(){
    let (_t,root,p)=fixture(2);Capacity::install_empty(&root,&p).unwrap();
    let original=Capacity::open(&root,&p).unwrap();original.reserve(&p.generation,&"1".repeat(64)).unwrap();
    let before=fs::read(root.join(JOURNAL)).unwrap();
    let selected=Capacity::load_selected(&root,&p).unwrap();
    assert_eq!(selected.inspect().unwrap().retained_slots,1);
    assert_eq!(selected.inspect().unwrap(),original.inspect().unwrap());
    assert_eq!(fs::read(root.join(JOURNAL)).unwrap(),before);
    let (_other,other_root,_)=fixture(2);assert!(Capacity::load_selected(&other_root,&p).is_err());
    for field in ["generation","release","limit"] {
        let mut changed=p.clone();
        match field {"generation"=>{changed.generation="other".into();changed.database.profile.authority_generation="other".into();},
            "release"=>changed.provider_workspaces.adapter_release_sha256="e".repeat(64),
            _=>changed.provider_workspaces.maximum_attempts=3}
        assert!(Capacity::load_selected(&root,&changed).is_err(),"{field}");
        assert_eq!(fs::read(root.join(JOURNAL)).unwrap(),before);
    }
    let mut changed=before.clone();changed[0]=b'[';fs::write(root.join(JOURNAL),&changed).unwrap();
    assert!(Capacity::load_selected(&root,&p).is_err());
    assert_eq!(fs::read(root.join(JOURNAL)).unwrap(),changed);
}
#[test]
fn missing_torn_replaced_or_extra_controls_fail_without_repair(){
    for fault in ["missing","torn","replace","unknown"] {
        let (_t,root,p)=fixture(2);Capacity::install_empty(&root,&p).unwrap();let cap=Capacity::open(&root,&p).unwrap();
        match fault {
            "missing"=>fs::remove_file(root.join(JOURNAL)).unwrap(),
            "torn"=>OpenOptions::new().append(true).open(root.join(JOURNAL)).unwrap().write_all(b"abc").unwrap(),
            "replace"=>{let raw=fs::read(root.join(JOURNAL)).unwrap();fs::remove_file(root.join(JOURNAL)).unwrap();
                let mut f=OpenOptions::new().write(true).create_new(true).mode(0o600).open(root.join(JOURNAL)).unwrap();f.write_all(&raw).unwrap();},
            _=>fs::write(root.join("unknown"),b"keep").unwrap(),
        }
        assert!(cap.reserve(&p.generation,&"1".repeat(64)).is_err(),"{fault}");
        assert!(!root.join("1".repeat(64)).exists());
        assert!(Capacity::open(&root,&p).is_err(),"{fault}");
    }
}
#[test]
fn two_independent_handles_cannot_overallocate_one_slot(){
    let (_t,root,p)=fixture(1);Capacity::install_empty(&root,&p).unwrap();
    let a=Capacity::open(&root,&p).unwrap();let b=Capacity::open(&root,&p).unwrap();
    let barrier=Arc::new(std::sync::Barrier::new(2));let b1=barrier.clone();let g=p.generation.clone();
    let t=std::thread::spawn(move||{b1.wait();a.reserve(&g,&"1".repeat(64))});
    barrier.wait();let second=b.reserve(&p.generation,&"2".repeat(64));let first=t.join().unwrap();
    assert_eq!(usize::from(first.is_ok())+usize::from(second.is_ok()),1);
    assert_eq!(fs::read_dir(root).unwrap().count(),2);
}
#[test]
fn wrong_generation_expired_window_and_replaced_root_do_not_create_attempts(){
    let (_t,root,mut p)=fixture(1);p.valid_until_unix_seconds=2;Capacity::install_empty(&root,&p).unwrap();
    let cap=Capacity::open(&root,&p).unwrap();
    assert!(cap.reserve("other",&"1".repeat(64)).is_err());assert!(cap.reserve(&p.generation,&"1".repeat(64)).is_err());
    // A previously committed slot remains readable even after the window ends.
    let mut lock=cap.lock().unwrap();lock.write_all(format!("{}\n","1".repeat(64)).as_bytes()).unwrap();lock.sync_all().unwrap();drop(lock);
    cap.retained(&p.generation,&"1".repeat(64)).unwrap();
    fs::rename(&root,root.with_extension("old")).unwrap();fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    assert!(cap.retained(&p.generation,&"1".repeat(64)).is_err());
}
#[test]
fn wrong_boot_and_slot_identity_refuse_new_work(){
    let (_t,root,mut p)=fixture(1);p.boot_id="00000000-0000-4000-8000-000000000003".into();
    Capacity::install_empty(&root,&p).unwrap();let cap=Capacity::open(&root,&p).unwrap();
    assert!(cap.reserve(&p.generation,&"1".repeat(64)).is_err());
    let mut changed=p.clone();changed.provider_workspaces.slot_journal.inode+=1;
    assert!(Capacity::open(&root,&changed).is_err());
}
#[test]
#[ignore="requires explicit disposable Linux root container and root-private tmpfs"]
fn root_protected_loader_checks_actual_executable_and_cold_custody(){
    assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(std::env::var("ONESESH_WORKSPACE_DISPOSABLE_ROOT_TEST").unwrap(),"1");
    let (_t,root,mut p)=fixture(1);
    p.installed_daemon_sha256=hash(&fs::read("/proc/self/exe").unwrap());
    Capacity::install_empty(&root,&p).unwrap();
    let controls=tempfile::tempdir_in("/root-drill").unwrap();let path=controls.path().join("geometry.json");
    let raw=encoded(&p).unwrap();fs::write(&path,&raw).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
    let cap=Capacity::load(&root,&path,&hash(&raw),&p.generation,&p.provider_workspaces.adapter_release_sha256).unwrap();
    cap.reserve(&p.generation,&"1".repeat(64)).unwrap();drop(cap);
    let reopened=Capacity::load(&root,&path,&hash(&raw),&p.generation,&p.provider_workspaces.adapter_release_sha256).unwrap();
    reopened.retained(&p.generation,&"1".repeat(64)).unwrap();
    assert!(Capacity::load(&root,&path,&"e".repeat(64),&p.generation,&p.provider_workspaces.adapter_release_sha256).is_err());
    assert!(Capacity::load(&root,&path,&hash(&raw),"other",&p.provider_workspaces.adapter_release_sha256).is_err());
    fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Capacity::load(&root,&path,&hash(&raw),&p.generation,&p.provider_workspaces.adapter_release_sha256).is_err());
}

#[test]
#[ignore="requires explicit disposable root container and separately compiled labd"]
fn actual_control_binary_prepares_initializes_and_inspects_without_reset(){
    assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(std::env::var("ONESESH_WORKSPACE_DISPOSABLE_ROOT_TEST").unwrap(),"1");
    let bin=PathBuf::from(std::env::var("ONESESH_WORKSPACE_CONTROL_BINARY").unwrap());
    assert!(bin.is_absolute());
    let (_t,root,mut p)=fixture(2);
    // Fixture-only removal before the first invocation; no recovery/reset path.
    fs::remove_file(root.join(JOURNAL)).unwrap();
    let run=|arguments:Vec<String>| {
        std::process::Command::new(&bin).arg("provider-workspace-control-v1").args(arguments)
            .env_remove("LISTEN_PID").env_remove("LISTEN_FDS").env_remove("LISTEN_FDNAMES")
            .output().unwrap()
    };
    let base=vec!["--workspace-action".into(),"prepare".into(),"--workspace-root".into(),root.to_str().unwrap().into()];
    let mut mixed=base.clone();mixed.extend(["--db".into(),root.join("must-not-exist.db").to_str().unwrap().into()]);
    assert!(!run(mixed).status.success());assert_eq!(fs::read_dir(&root).unwrap().count(),0);
    let prepared=run(base.clone());assert!(prepared.status.success(),"{}",String::from_utf8_lossy(&prepared.stderr));
    let result:serde_json::Value=serde_json::from_slice(&prepared.stdout).unwrap();
    p.provider_workspaces.slot_journal=serde_json::from_value(result["slot_journal"].clone()).unwrap();
    assert_eq!(result["root"],serde_json::to_value(p.provider_workspaces.root).unwrap());
    assert_eq!(result["execution_authority"],false);
    assert!(!run(base).status.success());assert_eq!(fs::metadata(root.join(JOURNAL)).unwrap().len(),0);
    let controls=tempfile::tempdir_in("/root-drill").unwrap();let path=controls.path().join("geometry.json");
    let write_profile=|profile:&Profile| {
        if path.exists() {fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}
        let raw=encoded(profile).unwrap();fs::write(&path,&raw).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();hash(&raw)
    };
    let args=|action:&str,digest:&str|vec!["--workspace-action".into(),action.into(),"--workspace-root".into(),root.to_str().unwrap().into(),
        GEOMETRY_ARGUMENT.into(),path.to_str().unwrap().into(),HASH_ARGUMENT.into(),digest.into(),
        "--generation".into(),p.generation.clone(),"--workspace-adapter-release".into(),p.provider_workspaces.adapter_release_sha256.clone()];
    let wrong=write_profile(&p);
    assert!(!run(args("initialize",&wrong)).status.success());assert_eq!(fs::metadata(root.join(JOURNAL)).unwrap().len(),0);
    // A different executable cannot initialize a geometry selected for labd.
    let mut selected=p.clone();selected.installed_daemon_sha256=hash(&fs::read(&bin).unwrap());
    let good=write_profile(&selected);
    let initialized=run(args("initialize",&good));assert!(initialized.status.success(),"{}",String::from_utf8_lossy(&initialized.stderr));
    let initial=fs::read(root.join(JOURNAL)).unwrap();
    let inspected=run(args("inspect",&good));assert!(inspected.status.success(),"{}",String::from_utf8_lossy(&inspected.stderr));
    let report:serde_json::Value=serde_json::from_slice(&inspected.stdout).unwrap();
    assert_eq!(report["status"]["retained_slots"],0);assert_eq!(report["service_started"],false);
    assert_eq!(initial,fs::read(root.join(JOURNAL)).unwrap());
    assert!(!run(args("initialize",&good)).status.success());assert_eq!(initial,fs::read(root.join(JOURNAL)).unwrap());
    // Simulated interruption after slot sync; inspection retains the missing directory's charge.
    let mut f=OpenOptions::new().append(true).open(root.join(JOURNAL)).unwrap();
    f.write_all(format!("{}\n","1".repeat(64)).as_bytes()).unwrap();f.sync_all().unwrap();
    let retained=fs::read(root.join(JOURNAL)).unwrap();let observed=run(args("inspect",&good));
    assert!(observed.status.success());let report:serde_json::Value=serde_json::from_slice(&observed.stdout).unwrap();
    assert_eq!(report["status"]["retained_slots"],1);assert_eq!(retained,fs::read(root.join(JOURNAL)).unwrap());
    f.write_all(b"partial").unwrap();f.sync_all().unwrap();let torn=fs::read(root.join(JOURNAL)).unwrap();
    assert!(!run(args("inspect",&good)).status.success());assert!(!run(args("initialize",&good)).status.success());
    assert_eq!(torn,fs::read(root.join(JOURNAL)).unwrap());
    assert!(!root.join("must-not-exist.db").exists());
}

#[test]
fn mapped_workspace_actual_73_identity_regression(){
    let (_t,_root,mut p)=fixture(2);
    p.primary.root.device=66305;p.primary.root.mount_id=57;
    p.provider_workspaces.root=Location{device:66305,inode:264462,mount_id:57};
    p.provider_workspaces.slot_journal=Location{device:66305,inode:264463,mount_id:57};
    let layout=crate::activation_targets::Layout{schema_version:1,profile:"private_linux_tiny_target_layout_v1".into(),
      alias:crate::activation::DirectoryIdentity{path:"/var/lib/research-lab-rust-2881".into(),device:66305,inode:262146},
      host_mount:"/srv/research-lab-private".into(),filesystem_root:"/rust-authority-2881".into(),mount_major:259,mount_minor:1};
    let bytes=encoded(&layout).unwrap();
    let r=mapping::Record{schema_version:2,profile:"provider_workspace_namespace_join_v2".into(),layout_sha256:hash(&bytes),layout_json:String::from_utf8(bytes).unwrap(),
      local_mountinfo:"562 1 259:1 /rust-authority-2881 /var/lib/research-lab-rust-2881 rw,nosuid,nodev,noexec - ext4 /dev/nvme1n1 rw\n".into(),
      local_path:"/var/lib/research-lab-rust-2881/state/provider-workspaces".into(),alias_device:66305,alias_inode:262146,
      local_root:Location{device:66305,inode:264462,mount_id:562},local_slot:Location{device:66305,inode:264463,mount_id:562},
      host_root:p.provider_workspaces.root,host_slot:p.provider_workspaces.slot_journal};
    assert_ne!(r.local_root,r.host_root);r.verify(&p).unwrap();
    for change in 0..6 {let mut bad=r.clone();match change {
      0=>bad.local_root.mount_id+=1,1=>bad.local_root.device+=1,2=>bad.local_slot.inode+=1,
      3=>bad.local_mountinfo=bad.local_mountinfo.replace("/rust-authority-2881 ","/unrelated "),
      4=>bad.local_path="/var/lib/research-lab-rust-2881/scratch/work".into(),_=>bad.host_root.mount_id+=1}
      assert!(bad.verify(&p).is_err(),"mutation {change}");}
}

#[cfg(target_os="linux")]
#[test]
#[ignore="requires explicit disposable root guest with dedicated ext4 volume; never host"]
fn mapped_workspace_real_separate_namespace(){
    assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref(),Ok("1"));
    let host=Path::new("/root-drill/staged-volume");
    assert!(fs::read_to_string("/proc/self/mountinfo").unwrap().lines().any(|l|l.split_whitespace().nth(4)==host.to_str()&&l.contains(" - ext4 ")));
    let (temp,root,p)=fixture_at(2,Some(host));
    let alias=Path::new("/root-drill/workspace-mapped-alias");fs::create_dir(alias).unwrap();
    let am=fs::metadata(temp.path()).unwrap();
    let layout=crate::activation_targets::Layout{schema_version:1,profile:"private_linux_tiny_target_layout_v1".into(),
      alias:crate::activation::DirectoryIdentity{path:alias.into(),device:am.dev(),inode:am.ino()},host_mount:host.into(),
      filesystem_root:Path::new("/").join(temp.path().file_name().unwrap()),mount_major:unsafe{libc::major(am.dev())} as u32,mount_minor:unsafe{libc::minor(am.dev())} as u32};
    let control=Path::new("/root-drill/workspace-mapped-layout.json");let raw=encoded(&layout).unwrap();
    let mut f=OpenOptions::new().write(true).create_new(true).mode(0o400).open(control).unwrap();f.write_all(&raw).unwrap();f.sync_all().unwrap();drop(f);
    let pin=crate::activation::FilePin{path:control.into(),sha256:hash(&raw)};
    assert_eq!(unsafe{libc::unshare(libc::CLONE_NEWNS)},0);
    let mount=|source:Option<&Path>,dest:&Path,flags:libc::c_ulong| {
      let a=source.map(|p|std::ffi::CString::new(p.as_os_str().as_encoded_bytes()).unwrap());
      let b=std::ffi::CString::new(dest.as_os_str().as_encoded_bytes()).unwrap();
      assert_eq!(unsafe{libc::mount(a.as_ref().map_or(std::ptr::null(),|a|a.as_ptr()),b.as_ptr(),std::ptr::null(),flags,std::ptr::null())},0);
    };
    mount(None,Path::new("/"),(libc::MS_REC|libc::MS_PRIVATE) as _);
    mount(Some(temp.path()),alias,libc::MS_BIND as _);
    mount(None,alias,(libc::MS_BIND|libc::MS_REMOUNT|libc::MS_NOSUID|libc::MS_NODEV|libc::MS_NOEXEC) as _);
    let local=alias.join("state/work");
    assert_ne!(location(&directory(&local).unwrap()).unwrap().mount_id,p.provider_workspaces.root.mount_id);
    assert!(Capacity::open(&local,&p).is_err());
    let thread_mounts=fs::read_to_string("/proc/thread-self/mountinfo").unwrap();
    let leader_mounts=fs::read_to_string("/proc/self/mountinfo").unwrap();
    let thread_rows=crate::activation_targets::mounts(thread_mounts.as_bytes()).unwrap();
    let selected:Vec<_>=thread_rows.iter().filter(|r|r.path==alias).collect();
    assert_eq!(selected.len(),1);let row=selected[0];
    assert_eq!(row.id.parse::<u64>().unwrap(),location(&directory(&local).unwrap()).unwrap().mount_id);
    assert_eq!(row.root,layout.filesystem_root);assert_eq!(row.filesystem,"ext4");
    assert!(["rw","noexec","nodev","nosuid"].iter().all(|s|row.options.contains(*s)));
    eprintln!("WORKSPACE_NAMESPACE_OBSERVATION local_mount={} host_mount={} thread_alias_rows={} leader_alias_rows={}",row.id,p.provider_workspaces.root.mount_id,selected.len(),crate::activation_targets::mounts(leader_mounts.as_bytes()).unwrap().iter().filter(|r|r.path==alias).count());
    let cap=Capacity::mapped(&local,&p,pin.clone(),true).unwrap();
    assert_eq!(cap.inspect().unwrap().schema_version,2);
    cap.reserve(&p.generation,&"1".repeat(64)).unwrap();drop(cap);
    let cap=Capacity::mapped(&local,&p,pin,false).unwrap();assert_eq!(cap.inspect().unwrap().retained_slots,1);
    assert!(Capacity::open(&local,&p).is_err());
    mount(Some(host),alias,libc::MS_BIND as _);
    assert!(cap.inspect().is_err());drop(cap);
    let path=std::ffi::CString::new(alias.as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe{libc::umount2(path.as_ptr(),libc::MNT_DETACH)},0);
    assert_eq!(unsafe{libc::umount2(path.as_ptr(),libc::MNT_DETACH)},0);
    fs::remove_dir(alias).unwrap();fs::remove_file(control).unwrap();drop(root);
}

#[test]
fn workspace_header_selector_rejects_special_and_substituted_files(){
    let (t,root,p)=fixture(2);Capacity::install_empty(&root,&p).unwrap();
    assert!(!Capacity::mapped_header_selected(&root).unwrap());
    fs::remove_file(root.join(JOURNAL)).unwrap();
    let other=t.path().join("other");fs::write(&other,b"{\"schema_version\":2}\n").unwrap();
    std::os::unix::fs::symlink(&other,root.join(JOURNAL)).unwrap();
    assert!(Capacity::mapped_header_selected(&root).is_err());fs::remove_file(root.join(JOURNAL)).unwrap();
    let c=std::ffi::CString::new(root.join(JOURNAL).as_os_str().as_encoded_bytes()).unwrap();
    assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o600)},0);
    assert!(Capacity::mapped_header_selected(&root).is_err());fs::remove_file(root.join(JOURNAL)).unwrap();
    fs::write(root.join(JOURNAL),b"{\"schema_version\":2}\n").unwrap();
    fs::set_permissions(root.join(JOURNAL),fs::Permissions::from_mode(0o644)).unwrap();
    assert!(Capacity::mapped_header_selected(&root).is_err());
}
