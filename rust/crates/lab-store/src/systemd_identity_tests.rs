//! Typed synthetic properties and real inert child/pidfd faults, not production
//! systemd enrollment, SDK origin or authority. The director executes tests.
use super::*;
use serde_json::json;
use std::os::unix::fs::PermissionsExt;

fn selected(role:ServiceRole)->SelectedUnit{
    let name=if role==ServiceRole::Daemon{"fixture-daemon.service"}else{"fixture-sidecar.service"};
    let executable=FilePin::new(Path::new("/qualified/labd"),&"a".repeat(64)).unwrap();
    SelectedUnit::new(role,name,FilePin::new(&Path::new("/qualified").join(name),&"b".repeat(64)).unwrap(),Vec::new(),
        executable,vec!["/qualified/labd".into(),"--synthetic-fixture".into()],"fixture-user","fixture-group").unwrap()
}
fn fixture(s:&SelectedUnit,pid:u32,active:&str,sub:&str)->BTreeMap<Property,Value>{
    BTreeMap::from([
        (Property::Id,json!(s.name)),(Property::Names,json!([s.name])),(Property::LoadState,json!("loaded")),
        (Property::ActiveState,json!(active)),(Property::SubState,json!(sub)),(Property::FragmentPath,json!(s.fragment.path)),
        (Property::DropInPaths,json!([])),(Property::Transient,json!(false)),(Property::InvocationId,json!([1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16])),
        (Property::MainPid,json!(pid)),(Property::ExecStart,json!([["/qualified/labd",s.argv,false,1,1,0,0,pid,0,0]])),
        (Property::User,json!(s.user)),(Property::Group,json!(s.group)),
        (Property::Type,json!(if s.role==ServiceRole::Daemon{"exec"}else{"notify"})),
    ])
}
#[test]
fn scalar_signatures_are_exact_and_duplicate_or_unknown_outer_fields_are_refused(){
    assert_eq!(decode(Property::MainPid,br#"{"type":"u","data":206056}"#).unwrap(),json!(206056));
    assert_eq!(decode(Property::InvocationId,br#"{"type":"ay","data":[1,2,3]}"#).unwrap(),json!([1,2,3]));
    for raw in [br#"{"type":"u","data":1,"data":2}"#.as_slice(),
        br#"{"type":"u","data":1,"private":"CANARY"}"#.as_slice(),
        br#"{"type":"s","data":1}"#.as_slice(),br#"not JSON"#.as_slice()]{
        assert!(decode(Property::MainPid,raw).is_err());
    }
    assert!(decode(Property::MainPid,&vec![b'x';STDOUT_LIMIT+1]).is_err());
}
#[test]
fn name_owner_method_replies_require_exact_single_uint32_array_not_property_scalar(){
    assert_eq!(decode_name_owner(br#"{"type":"u","data":[1]}"#).unwrap(),1);
    assert_eq!(decode_name_owner(br#"{"type":"u","data":[0]}"#).unwrap(),0);
    assert_eq!(decode_name_owner(br#"{"type":"u","data":[4294967295]}"#).unwrap(),u32::MAX);
    for raw in [
        br#"{"type":"u","data":1}"#.as_slice(),
        br#"{"type":"u","data":[]}"#.as_slice(),
        br#"{"type":"u","data":[1,0]}"#.as_slice(),
        br#"{"type":"u","data":[-1]}"#.as_slice(),
        br#"{"type":"u","data":[1.0]}"#.as_slice(),
        br#"{"type":"u","data":[true]}"#.as_slice(),
        br#"{"type":"u","data":[4294967296]}"#.as_slice(),
        br#"{"type":"u","data":[null]}"#.as_slice(),
        br#"{"type":"u","data":[{"value":1}]}"#.as_slice(),
        br#"{"type":"au","data":[1]}"#.as_slice(),
        br#"{"type":"u","data":[1],"data":[0]}"#.as_slice(),
        br#"{"type":"u","type":"u","data":[1]}"#.as_slice(),
        br#"{"type":"u","data":[1],"unreviewed":"PRIVATE-CANARY"}"#.as_slice(),
        br#"{"type":"u","data":[1]} {}"#.as_slice(),b"not JSON".as_slice(),
    ]{assert!(decode_name_owner(raw).is_err());}
    assert!(decode_name_owner(&[]).is_err());
    assert!(decode_name_owner(&vec![b'x';STDOUT_LIMIT+1]).is_err());
}
#[test]
fn name_owner_queries_have_only_two_fixed_methods_and_one_fixed_bus_name(){
    let selected=selected(ServiceRole::Daemon);
    for method in NAME_OWNER_METHODS{
        let args=query_arguments(Query::NameOwner(method),None).unwrap();
        assert_eq!(args,vec!["--system","--json=short","--timeout=5s","call","org.freedesktop.DBus",
            "/org/freedesktop/DBus","org.freedesktop.DBus",method.name(),"s","org.freedesktop.systemd1"]);
        assert!(query_arguments(Query::NameOwner(method),Some(&selected)).is_err());
    }
    assert!(query_arguments(Query::Property(Property::MainPid),None).is_err());
    assert_eq!(query_arguments(Query::Property(Property::MainPid),Some(&selected)).unwrap(),
        vec!["--system","--json=short","--timeout=5s","get-property","org.freedesktop.systemd1",
            "/org/freedesktop/systemd1/unit/fixture_2ddaemon_2eservice","org.freedesktop.systemd1.Service","MainPID"]);
}
#[test]
fn name_owner_is_pid_one_uid_zero_and_stable_independently_of_selected_socket_peer(){
    let manager=selected_name_owner(1,0).unwrap_or_else(|_|panic!("selected manager rejected"));
    assert!(verify_name_owner_pair(manager,manager).is_ok());
    for (pid,uid) in [(0,0),(2,0),(1,1),(u32::MAX,0)]{
        assert!(selected_name_owner(pid,uid).is_err());
        assert_eq!(verify_name_owner_pair(manager,NameOwner{pid,uid}),Err("systemd_name_owner_changed"));
    }
    assert_eq!(verify_name_owner_pair(NameOwner{pid:2,uid:0},NameOwner{pid:2,uid:0}),Err("systemd_name_owner_differs"));
    // Synthetic selected metadata demonstrates two roles, not actual bus origin.
    let path=BusPathPin::new(1,1,0,0,0o755).unwrap();
    let bus=SelectedBusCustody::new(path.clone(),path.clone(),path,42,100,100).unwrap();
    assert_ne!(bus.pid as u32,manager.pid);assert_ne!(bus.uid,manager.uid);
}
fn synthetic_original(query:Query)->PrivatePropertyOriginal{
    PrivatePropertyOriginal{query,stdout:b"synthetic-private-original".to_vec(),stderr:Vec::new(),exit_code:Some(0),complete:true,child_reaped:true}
}
#[test]
fn retained_original_order_brackets_both_unit_snapshots_with_owner_observations(){
    let mut originals:Vec<_>=observation_query_order().into_iter().map(synthetic_original).collect();
    assert_eq!(originals.len(),32);assert!(verify_original_order(&originals).is_ok());
    assert!(originals[0].query==Query::NameOwner(NameOwnerMethod::ProcessId));
    assert!(originals[1].query==Query::NameOwner(NameOwnerMethod::UserId));
    assert!(originals[2].query==Query::Property(Property::Id));
    assert!(originals[16].query==Query::Property(Property::Id));
    assert!(originals[30].query==Query::NameOwner(NameOwnerMethod::ProcessId));
    assert!(originals[31].query==Query::NameOwner(NameOwnerMethod::UserId));
    originals.swap(0,1);assert!(verify_original_order(&originals).is_err());originals.swap(0,1);
    originals.swap(1,2);assert!(verify_original_order(&originals).is_err());originals.swap(1,2);
    originals.swap(16,17);assert!(verify_original_order(&originals).is_err());originals.swap(16,17);
    originals.pop();assert!(verify_original_order(&originals).is_err());
    originals.push(synthetic_original(Query::NameOwner(NameOwnerMethod::UserId)));
    assert!(verify_original_order(&originals).is_ok());
    originals.push(synthetic_original(Query::NameOwner(NameOwnerMethod::UserId)));
    assert!(verify_original_order(&originals).is_err());
}

const RETAINED_PID:u32=i32::MAX as u32-1;
const RETAINED_INVOCATION:[u8;16]=[1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16];
fn retained_fixture(selected:&SelectedUnit)->Vec<PrivatePropertyOriginal>{
    let values=fixture(selected,RETAINED_PID,"active","running");
    observation_query_order().into_iter().map(|query|{
        let (signature,data)=match query{
            Query::NameOwner(NameOwnerMethod::ProcessId)=>("u",json!([1])),
            Query::NameOwner(NameOwnerMethod::UserId)=>("u",json!([0])),
            Query::Property(property)=>(property.signature(),values[&property].clone()),
        };
        PrivatePropertyOriginal{query,stdout:serde_json::to_vec(&json!({"type":signature,"data":data})).unwrap(),
            stderr:Vec::new(),exit_code:Some(0),complete:true,child_reaped:true}
    }).collect()
}
fn retained_views(originals:&[PrivatePropertyOriginal])->Vec<RetainedManagerOriginal<'_>>{
    originals.iter().map(|original|RetainedManagerOriginal{
        operation_kind:original.operation_kind(),operation_name:original.property(),
        stdout:original.stdout(),stderr:original.stderr(),exit_code:original.exit_code(),
        complete:original.complete(),child_reaped:original.child_reaped(),
    }).collect()
}
fn retained_property(originals:&mut [PrivatePropertyOriginal],snapshot:usize,property:Property,data:Value){
    let index=2+snapshot*PROPERTIES.len()+PROPERTIES.iter().position(|p|*p==property).unwrap();
    originals[index].stdout=serde_json::to_vec(&json!({"type":property.signature(),"data":data})).unwrap();
}
#[test]
fn retained_launch_accepts_historical_ready_roles_without_live_paths_or_self_pid(){
    // /qualified files are nonexistent metadata selections; no live file,
    // process or manager observation is involved in this pure result.
    for role in [ServiceRole::Daemon,ServiceRole::Sidecar]{
        let selected=selected(role);let originals=retained_fixture(&selected);
        assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_ok());
    }
}
#[test]
fn retained_launch_binds_expected_pid_invocation_and_never_uses_pre_ready_self(){
    let selected=selected(ServiceRole::Sidecar);let originals=retained_fixture(&selected);
    let views=retained_views(&originals);
    for pid in [0,u32::MAX,RETAINED_PID-1]{
        assert!(verify_retained_launch(&selected,pid,&RETAINED_INVOCATION,&views).is_err());
    }
    for invocation in [[0;16],[2;16]]{
        assert!(verify_retained_launch(&selected,RETAINED_PID,&invocation,&views).is_err());
    }
    let mut originals=retained_fixture(&selected);
    for snapshot in 0..2{
        retained_property(&mut originals,snapshot,Property::ActiveState,json!("activating"));
        retained_property(&mut originals,snapshot,Property::SubState,json!("start"));
    }
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
}
#[test]
fn retained_launch_requires_complete_successful_reaped_stderr_free_bounded_originals(){
    let selected=selected(ServiceRole::Daemon);
    for fault in 0..8{
        let mut originals=retained_fixture(&selected);
        match fault{
            0=>originals[2].complete=false,
            1=>originals[2].child_reaped=false,
            2=>originals[2].exit_code=None,
            3=>originals[2].exit_code=Some(1),
            4=>originals[2].stderr=b"PRIVATE-RETAINED-CANARY".to_vec(),
            5=>originals[2].stderr=vec![b'x';STDERR_LIMIT+1],
            6=>originals[2].stdout.clear(),
            7=>originals[2].stdout=vec![b'x';STDOUT_LIMIT+1],
            _=>unreachable!(),
        }
        let error=verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).unwrap_err();
        assert!(!format!("{error:?}").contains("PRIVATE-RETAINED-CANARY"));
    }
}
#[test]
fn retained_launch_rejects_missing_extra_reordered_or_relabelled_operations(){
    let selected=selected(ServiceRole::Daemon);let originals=retained_fixture(&selected);
    for (a,b) in [(0,1),(1,2),(16,17),(29,30),(30,31)]{
        let mut views=retained_views(&originals);views.swap(a,b);
        assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&views).is_err());
    }
    let mut views=retained_views(&originals);views.pop();
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&views).is_err());
    let mut views=retained_views(&originals);views.extend(retained_views(&originals[..1]));
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&views).is_err());
    let mut views=retained_views(&originals);views[0].operation_kind="property";
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&views).is_err());
    let mut views=retained_views(&originals);views[0].operation_name="GetConnectionUnixUser";
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&views).is_err());
}
#[test]
fn retained_launch_rechecks_fixed_manager_owner_before_and_after_both_snapshots(){
    let selected=selected(ServiceRole::Daemon);
    for (index,value) in [(0,2),(1,1),(30,2),(31,1)]{
        let mut originals=retained_fixture(&selected);
        originals[index].stdout=serde_json::to_vec(&json!({"type":"u","data":[value]})).unwrap();
        assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
    }
}
#[test]
fn retained_launch_reparses_original_reply_shapes_and_rejects_private_malformed_bytes(){
    let selected=selected(ServiceRole::Daemon);
    for (index,raw) in [
        (0,br#"{"type":"u","data":1}"#.as_slice()),
        (0,br#"{"type":"u","data":[true]}"#.as_slice()),
        (0,br#"{"type":"u","data":[1],"data":[1]}"#.as_slice()),
        (2,br#"{"type":"s","data":"fixture-daemon.service","private":"PRIVATE-RETAINED-CANARY"}"#.as_slice()),
        (2,b"PRIVATE-RETAINED-CANARY not JSON".as_slice()),
        (11,br#"{"type":"u","data":[2147483646]}"#.as_slice()),
    ]{
        let mut originals=retained_fixture(&selected);originals[index].stdout=raw.to_vec();
        let error=verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).unwrap_err();
        assert!(!format!("{error:?}").contains("PRIVATE-RETAINED-CANARY"));
    }
}
#[test]
fn retained_launch_checks_snapshot_equality_invocation_and_exact_selected_recipe(){
    let selected=selected(ServiceRole::Daemon);
    for property in [Property::InvocationId,Property::ActiveState,Property::MainPid]{
        let mut originals=retained_fixture(&selected);
        let value=match property{
            Property::InvocationId=>json!(vec![2;16]),Property::ActiveState=>json!("inactive"),
            Property::MainPid=>json!(RETAINED_PID-1),_=>unreachable!(),
        };
        retained_property(&mut originals,1,property,value);
        assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
    }
    let mut originals=retained_fixture(&selected);
    for snapshot in 0..2{retained_property(&mut originals,snapshot,Property::InvocationId,json!(vec![2;16]));}
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
    for (property,value) in [(Property::Names,json!(["alias.service"])),(Property::Transient,json!(true)),
        (Property::FragmentPath,json!("/unselected/fixture-daemon.service")),(Property::Type,json!("notify"))]{
        let mut originals=retained_fixture(&selected);
        for snapshot in 0..2{retained_property(&mut originals,snapshot,property,value.clone());}
        assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
    }
}
#[test]
fn retained_launch_preserves_full_uint64_exec_timestamps_and_compares_both_rows(){
    let selected=selected(ServiceRole::Daemon);let mut originals=retained_fixture(&selected);
    let mut row=fixture(&selected,RETAINED_PID,"active","running")[&Property::ExecStart].clone();
    for index in 3..7{row[0][index]=json!(u64::MAX);}
    for snapshot in 0..2{retained_property(&mut originals,snapshot,Property::ExecStart,row.clone());}
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_ok());
    row[0][3]=json!(u64::MAX-1);retained_property(&mut originals,1,Property::ExecStart,row.clone());
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
    row[0][3]=json!(-1);
    for snapshot in 0..2{retained_property(&mut originals,snapshot,Property::ExecStart,row.clone());}
    assert!(verify_retained_launch(&selected,RETAINED_PID,&RETAINED_INVOCATION,&retained_views(&originals)).is_err());
}
#[test]
fn exec_start_requires_one_exact_typed_ten_field_row(){
    let good=json!([["/qualified/labd",["/qualified/labd","--fixture"],false,1,1,0,0,206056,0,0]]);
    let row=start_row(&good).unwrap();assert_eq!(row.pid,206056);
    for (index,value) in [(0,json!(false)),(1,json!("argv")),(2,json!(0)),(3,json!(-1)),(4,json!(1.5)),
        (7,json!(u32::MAX as u64+1)),(8,json!(i32::MAX as i64+1)),(9,json!(true))]{
        let mut bad=good.clone();bad[0][index]=value;assert!(start_row(&bad).is_err());
    }
    let mut short=good.clone();short[0].as_array_mut().unwrap().pop();assert!(start_row(&short).is_err());
    let mut long=good.clone();long[0].as_array_mut().unwrap().push(json!(0));assert!(start_row(&long).is_err());
    assert!(start_row(&json!([good[0],good[0]])).is_err());
    let mut full_uint64=good;full_uint64[0][3]=json!(u64::MAX);assert!(start_row(&full_uint64).is_ok());
}
#[test]
fn sidecar_pre_ready_is_independent_of_daemon_and_cannot_accept_post_ready_phase(){
    let selected=selected(ServiceRole::Sidecar);let pid=std::process::id();
    let before=fixture(&selected,pid,"activating","start");
    assert!(normalize(&before,&selected,ExpectedPhase::SidecarPreReadySelf).is_ok());
    assert!(normalize(&before,&selected,ExpectedPhase::SidecarReady).is_err());
    let running=fixture(&selected,pid,"active","running");
    assert!(normalize(&running,&selected,ExpectedPhase::SidecarReady).is_ok());
    assert!(normalize(&running,&selected,ExpectedPhase::SidecarPreReadySelf).is_err());
    assert!(normalize(&running,&selected,ExpectedPhase::DaemonReadySelf).is_err());
    let mut wrong_pid=before;wrong_pid.insert(Property::MainPid,json!(pid+1));
    wrong_pid.get_mut(&Property::ExecStart).unwrap()[0][7]=json!(pid+1);
    assert!(normalize(&wrong_pid,&selected,ExpectedPhase::SidecarPreReadySelf).is_err());
}
#[test]
fn native_exec_sidecar_binds_exact_manager_argv_and_running_phase(){
    let mut selected=selected(ServiceRole::Sidecar);
    selected.argv.push("b".repeat(64));
    let pid=std::process::id();
    let mut running=fixture(&selected,pid,"active","running");
    assert!(normalize(&running,&selected,ExpectedPhase::NativeSidecarReady).is_err());
    running.insert(Property::Type,json!("exec"));
    assert!(normalize(&running,&selected,ExpectedPhase::NativeSidecarReady).is_ok());
    assert!(normalize(&running,&selected,ExpectedPhase::SidecarReady).is_err());
    let mut wrong_argv=running.clone();
    wrong_argv.get_mut(&Property::ExecStart).unwrap()[0][1][2]=json!("0".repeat(64));
    assert!(normalize(&wrong_argv,&selected,ExpectedPhase::NativeSidecarReady).is_err());
    running.insert(Property::SubState,json!("start"));
    assert!(normalize(&running,&selected,ExpectedPhase::NativeSidecarReady).is_err());
}
#[test]
fn daemon_ready_joins_actual_self_or_exact_presented_peer_pid(){
    let selected=selected(ServiceRole::Daemon);let pid=std::process::id();
    let values=fixture(&selected,pid,"active","running");
    assert!(normalize(&values,&selected,ExpectedPhase::DaemonReadySelf).is_ok());
    assert!(normalize(&values,&selected,ExpectedPhase::DaemonReadyPeer(pid)).is_ok());
    assert!(normalize(&values,&selected,ExpectedPhase::DaemonReadyPeer(pid+1)).is_err());
    assert!(normalize(&values,&selected,ExpectedPhase::SidecarReady).is_err());
}
#[test]
fn aliases_transient_extra_dropins_and_changed_release_bindings_are_refused(){
    let selected=selected(ServiceRole::Daemon);let pid=std::process::id();let good=fixture(&selected,pid,"active","running");
    for (property,value) in [(Property::Id,json!("alias.service")),(Property::Names,json!([selected.name,"alias.service"])),
        (Property::Transient,json!(true)),(Property::DropInPaths,json!(["/unreviewed.conf"])),
        (Property::FragmentPath,json!("/unreviewed.service")),(Property::User,json!("another-user")),
        (Property::Group,json!("another-group")),(Property::Type,json!("forking"))]{
        let mut bad=good.clone();bad.insert(property,value);assert!(normalize(&bad,&selected,ExpectedPhase::DaemonReadySelf).is_err());
    }
    for (index,value) in [(0,json!("/unreviewed/labd")),(1,json!(["/qualified/labd","--extra"])),(2,json!(true)),(7,json!(pid+1))]{
        let mut bad=good.clone();bad.get_mut(&Property::ExecStart).unwrap()[0][index]=value;
        assert!(normalize(&bad,&selected,ExpectedPhase::DaemonReadySelf).is_err());
    }
}
#[test]
fn invocation_and_pid_values_preserve_typed_bounds(){
    let selected=selected(ServiceRole::Daemon);let pid=std::process::id();let good=fixture(&selected,pid,"active","running");
    for value in [json!(vec![0;16]),json!([1,2]),json!(vec![false;16]),json!(vec![256;16])]{
        let mut bad=good.clone();bad.insert(Property::InvocationId,value);assert!(normalize(&bad,&selected,ExpectedPhase::DaemonReadySelf).is_err());
    }
    for value in [json!(0),json!(-1),json!(1.5),json!([pid]),json!(u32::MAX as u64+1)]{
        let mut bad=good.clone();bad.insert(Property::MainPid,value);assert!(normalize(&bad,&selected,ExpectedPhase::DaemonReadySelf).is_err());
    }
}
#[test]
fn unit_names_paths_and_property_object_encoding_are_closed(){
    assert_eq!(unit_object_path("research-lab-rust-2885.service"),"/org/freedesktop/systemd1/unit/research_2dlab_2drust_2d2885_2eservice");
    assert!(FilePin::new(Path::new("relative"),&"a".repeat(64)).is_err());
    for name in ["template@instance.service","../bad.service","wild*.service",".service"]{
        let fragment=FilePin::new(&Path::new("/qualified").join(name),&"a".repeat(64));
        if let Ok(fragment)=fragment{assert!(SelectedUnit::new(ServiceRole::Daemon,name,fragment,Vec::new(),
            FilePin::new(Path::new("/qualified/labd"),&"b".repeat(64)).unwrap(),vec!["/qualified/labd".into()],"user","group").is_err());}
    }
}
#[test]
fn public_error_and_debug_never_display_originals_or_private_argv(){
    let error=ObservationError{code:"typed_refusal",cleanup_pending:Some(false),originals:vec![PrivatePropertyOriginal{
        query:Query::Property(Property::ExecStart),stdout:b"PRIVATE-ARGV-CANARY".to_vec(),stderr:b"PRIVATE-ERROR-CANARY".to_vec(),exit_code:Some(1),complete:true,child_reaped:true,
    }]};
    let display=format!("{error} {error:?}");assert!(!display.contains("PRIVATE"));
    assert_eq!(error.private_originals()[0].stdout(),b"PRIVATE-ARGV-CANARY");
}

fn inert_command(path:&str,args:&[&str])->Child{
    Command::new(path).args(args).env_clear().env("PATH","/usr/bin:/bin").env("LANG","C")
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped()).process_group(0).spawn().unwrap()
}
#[test]
fn complete_inert_process_output_is_retained_without_becoming_manager_origin(){
    let bytes="{\"type\":\"u\",\"data\":1}";
    let child=inert_command("/usr/bin/printf",&["%s",bytes]);let mut state=RunnerState{pending:None};
    let original=match run_child(child,Query::Property(Property::MainPid),&Cancellation::new(),Instant::now()+Duration::from_secs(2),&mut state){
        Ok(original)=>original,Err(_)=>panic!("inert bounded process receipt refused"),
    };
    assert_eq!(original.stdout(),bytes.as_bytes());assert!(original.stderr().is_empty());
    assert!(original.complete());assert!(original.child_reaped());assert_eq!(original.exit_code(),Some(0));
    assert_eq!(decode(Property::MainPid,original.stdout()).unwrap(),json!(1));
    assert!(state.pending.is_none());
}
#[test]
fn complete_inert_method_reply_retains_fixed_method_identity_without_manager_origin(){
    let bytes="{\"type\":\"u\",\"data\":[1]}";
    let child=inert_command("/usr/bin/printf",&["%s",bytes]);let mut state=RunnerState{pending:None};
    let original=match run_child(child,Query::NameOwner(NameOwnerMethod::ProcessId),&Cancellation::new(),Instant::now()+Duration::from_secs(2),&mut state){
        Ok(original)=>original,Err(_)=>panic!("inert bounded method receipt refused"),
    };
    assert_eq!(original.property(),"GetConnectionUnixProcessID");assert_eq!(original.operation_kind(),"name_owner_method");
    assert_eq!(original.stdout(),bytes.as_bytes());assert_eq!(decode_name_owner(original.stdout()).unwrap(),1);
    assert!(original.complete());assert!(original.child_reaped());assert!(state.pending.is_none());
}
#[test]
fn cancellation_and_timeout_kill_and_reap_the_owned_inert_child(){
    for cancelled in [false,true]{
        let child=inert_command("/bin/sleep",&["10"]);let cancellation=Cancellation::new();if cancelled{cancellation.cancel();}
        let mut state=RunnerState{pending:None};let began=Instant::now();
        let outcome=run_child(child,Query::Property(Property::MainPid),&cancellation,Instant::now()+Duration::from_millis(20),&mut state);
        let (code,original)=match outcome{Err(failure)=>failure,Ok(_)=>panic!("inert child unexpectedly accepted")};
        assert_eq!(code,if cancelled{"manager_cancelled"}else{"manager_deadline"});
        assert!(original.child_reaped());assert!(!original.complete());assert!(state.pending.is_none());
        assert!(began.elapsed()<Duration::from_secs(3));
    }
}
#[test]
fn oversized_inert_output_is_bounded_and_child_is_reaped(){
    let child=inert_command("/usr/bin/yes",&[]);let mut state=RunnerState{pending:None};
    let result=run_child(child,Query::Property(Property::MainPid),&Cancellation::new(),Instant::now()+Duration::from_secs(2),&mut state);
    let (code,original)=match result{Err(failure)=>failure,Ok(_)=>panic!("unbounded output accepted")};
    assert_eq!(code,"manager_output_bound");assert!(original.stdout().len()<=STDOUT_LIMIT+1);
    assert!(original.stderr().len()<=STDERR_LIMIT+1);assert!(original.child_reaped());assert!(state.pending.is_none());
}
#[test]
fn pending_exact_child_blocks_new_observation_until_explicit_cleanup(){
    let mut child=inert_command("/bin/sleep",&["10"]);let out=child.stdout.take();let err=child.stderr.take();
    let mut state=RunnerState{pending:Some(ManagedChild{child,out,err,stdout:Vec::new(),stderr:Vec::new(),status:None,query:Query::Property(Property::MainPid)})};
    assert!(require_idle(&state).is_err());assert_eq!(cleanup_state(&mut state),CleanupStatus::Reaped);
    assert!(require_idle(&state).is_ok());assert_eq!(cleanup_state(&mut state),CleanupStatus::NothingPending);
}
#[test]
#[cfg_attr(not(target_os="linux"),ignore="actual Linux pidfd/fdinfo semantics")]
fn actual_pidfd_tracks_selected_inert_child_and_detects_exit(){
    let mut child=inert_command("/bin/sleep",&["10"]);let lifetime=PidLifetime::open(child.id()).unwrap();lifetime.check().unwrap();
    child.kill().unwrap();child.wait().unwrap();assert!(lifetime.check().is_err());
}
#[cfg(not(target_os="linux"))]
#[test]
fn non_linux_reader_refuses_before_fixed_path_or_peer_acquisition(){
    let pin=BusPathPin::new(1,1,0,0,0o755).unwrap();
    let bus=SelectedBusCustody::new(pin.clone(),pin.clone(),pin,std::process::id(),0,0).unwrap();
    assert!(matches!(FixedSystemdReader::new(&"a".repeat(64),bus),Err(LabError::Invalid(s)) if s=="systemd startup custody requires Linux"));
}
#[test]
#[ignore="requires explicit Linux uid0 root-file custody qualification"]
fn actual_root_0644_unit_and_0755_reader_policy_is_pinned_not_owner_write_prohibited(){
    assert!(cfg!(target_os="linux"));assert_eq!(unsafe{libc::geteuid()},0);
    let t=tempfile::tempdir().unwrap();let path=t.path().join("fixture.service");fs::write(&path,b"generated-unit").unwrap();
    fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();
    let pin=FilePin::new(&path,&sagrada_lab::sha256(b"generated-unit")).unwrap();let held=RootFile::inspect(pin,1024,false).unwrap();held.check().unwrap();
    fs::write(&path,b"changed-unit").unwrap();assert!(held.check().is_err());
    let executable=t.path().join("fixture-reader");fs::write(&executable,b"generated-not-executed").unwrap();
    fs::set_permissions(&executable,fs::Permissions::from_mode(0o755)).unwrap();
    RootFile::inspect(FilePin::new(&executable,&sagrada_lab::sha256(b"generated-not-executed")).unwrap(),1024,true).unwrap().check().unwrap();
    fs::set_permissions(&executable,fs::Permissions::from_mode(0o775)).unwrap();
    assert!(RootFile::inspect(FilePin::new(&executable,&sagrada_lab::sha256(b"generated-not-executed")).unwrap(),1024,true).is_err());
}
