//! Generated comparison fixtures; never authenticated custody or live proof.
use super::*;
use serde_json::json;
fn original_value(value:serde_json::Value)->crate::tiny_host_observer::Original {
    let raw=record(&value).unwrap();
    crate::tiny_host_observer::Original {bytes:raw.len()as u64,sha256:sagrada_lab::sha256(&raw),body_base64:STANDARD.encode(raw)}
}
fn fixture()->(ObservedResponse,PreparationOriginal,SelfImageFact,ExpectedWindowSelection) {
    let mut f=super::super::tests::fixture_version(5);
    let geom=sagrada_lab::sha256(&record(&f.config.geometry).unwrap());
    let daemon=f.config.geometry.installed_daemon_sha256.clone();
    let image=SelfImageFact {schema_version:1,profile:"held_rust_caller_executable_file_v1".into(),
        provenance:"rust_caller_proc_self_exe".into(),installed_path:format!("/opt/research-lab-rust/sha256-{daemon}/labd"),
        sha256:daemon.clone(),bytes:4096,device:17,inode:99,pid:123,uid:11001,gid:11001,
        boot_id:f.response.boot_id.clone(),mapped_memory_verified:false,collector_measured_running_image:false};
    let expected=ExpectedWindowSelection {binding:core::operating_window::Binding {schema_version:1,
        profile:core::operating_window::PROFILE.into(),generation:f.response.generation.clone(),window_id:"generated-window".into(),
        manifest_sha256:"5".repeat(64),maximum_new_worker_starts:1,valid_from_unix_seconds:100,valid_until_unix_seconds:200},
        boot_id:f.response.boot_id.clone(),geometry_sha256:geom.clone(),installed_daemon_sha256:daemon.clone(),
        worker_release_sha256:"3".repeat(64),worker_image_id:format!("sha256:{}","4".repeat(64))};
    let window=crate::existing_host::operating_window_inspection::tests::fixture(&f.response.generation,&f.response.boot_id,&geom,&daemon,150);
    let exe=format!("/opt/onesesh-tiny-host-v2/{}/supervisor.pyz","3".repeat(64));
    f.response.originals.insert("operating_window_inspection".into(),original_value(window));
    f.response.originals.insert("worker_manifest".into(),original_value(json!({"image_id":expected.worker_image_id,
        "supervisor_executable":exe,"files":{exe:{"sha256":"3".repeat(64)}}})));
    f.response.findings.service_package=crate::tiny_host_observer::Finding {status:FindingStatus::Matched,
        code:"protected_package_observed".into(),original_roles:vec!["worker_manifest".into(),"worker_files".into()]};
    f.response.findings.operating_window=crate::tiny_host_observer::Finding {status:FindingStatus::Matched,
        code:"installed_window_inspected".into(),original_roles:vec!["operating_window_inspection".into()]};
    let v3=PreparationOriginal {staged_policy:None,schema_version:3,profile:ORIGINAL_PROFILE.into(),command:f.command,
        generation:f.response.generation.clone(),policy_sha256:f.status.plan.existing_host_policy_sha256.clone(),
        policy:f.policy,configuration:f.config,canonical_plan:f.status.plan.clone(),captured_roots:CapturedRoots::from_status(&f.status),
        collector_client_json:String::from_utf8(record(&f.client).unwrap()).unwrap(),collector_response_json:String::from_utf8(record(&f.response).unwrap()).unwrap()};
    (f.response,v3,image,expected)
}
fn interval()->OwnedCaptureInterval {OwnedCaptureInterval {before_unix_seconds:149,after_unix_seconds:151}}
#[test]
fn pure_selection_joins_exact_response_without_claiming_live_custody() {
    let (r,v,i,e)=fixture();let selected=select_inputs(&r,&v,&i,&interval(),e).unwrap();
    assert_eq!(selected.remaining_closure().len(),4); // still includes owned acquisition here
    assert!(!selected.observed_unknown_scope().is_empty());
}
#[test]
fn response_identity_geometry_image_and_worker_differences_refuse() {
    for field in ["response","geometry","daemon","worker","image","boot","missing_manifest","missing_window","package","window"] {
        let (mut r,mut v,i,mut e)=fixture();
        match field {
            "response"=>v.collector_response_json.push(' '),
            "geometry"=>e.geometry_sha256="a".repeat(64),
            "daemon"=>e.installed_daemon_sha256="a".repeat(64),
            "worker"=>e.worker_release_sha256="a".repeat(64),
            "image"=>e.worker_image_id=format!("sha256:{}","a".repeat(64)),
            "boot"=>e.boot_id="20000000-0000-4000-8000-000000000002".into(),
            "missing_manifest"=>{r.originals.remove("worker_manifest");},
            "missing_window"=>{r.originals.remove("operating_window_inspection");},
            "package"=>r.findings.service_package.status=FindingStatus::Unavailable,
            _=>r.findings.operating_window.status=FindingStatus::Unavailable,
        }
        if field!="response" {v.collector_response_json=String::from_utf8(record(&r).unwrap()).unwrap();}
        assert!(select_inputs(&r,&v,&i,&interval(),e).is_err(),"{field}");
    }
}
#[test]
fn originals_cannot_be_corrupt_or_oversized_and_interval_must_span_observation() {
    for role in ["worker_manifest","operating_window_inspection"] {
        for corrupt in [false,true] {
            let (mut r,mut v,i,e)=fixture();let o=r.originals.get_mut(role).unwrap();
            if corrupt {o.sha256="f".repeat(64);}else{o.bytes=32769;}
            v.collector_response_json=String::from_utf8(record(&r).unwrap()).unwrap();
            assert!(select_inputs(&r,&v,&i,&interval(),e).is_err());
        }
    }
    for (a,b) in [(151,149),(151,152),(140,149)] {
        let (r,v,i,e)=fixture();assert!(select_inputs(&r,&v,&i,&OwnedCaptureInterval {before_unix_seconds:a,after_unix_seconds:b},e).is_err());
    }
}

pub(in crate::existing_host::storage_v3) fn assert_unfinalized_refuses(prepared:PreparedStorageAcquisitionV3) {
    let (_,_,_,e)=fixture();
    assert!(prepared.physical_capture_interval.is_none());
    assert!(prepared.is_fresh());
    let error=prepared.select_owned_window(e).err().expect("missing live interval must refuse");
    assert!(error.to_string().contains("actual finalized Store capture interval"));
}

#[test]
fn fixed_cap_preserves_subseconds_and_earlier_original_bound() {
    let anchor=Instant::now();
    let original=anchor+Duration::from_secs(30);
    let cap=fixed_window_deadline(anchor,Duration::new(199,900_000_000),original,200).unwrap();
    assert_eq!(cap,anchor+Duration::from_millis(100));
    let earlier=anchor+Duration::from_millis(25);
    assert_eq!(fixed_window_deadline(anchor,Duration::new(199,900_000_000),earlier,200).unwrap(),earlier);
    assert!(fixed_window_deadline(anchor,Duration::from_secs(200),original,200).is_err());
    assert!(fixed_window_deadline(anchor,Duration::new(200,1),original,200).is_err());
}
#[test]
fn post_guard_check_refuses_exact_boundary_and_forward_wall_jump() {
    let (_,_,_,expected)=fixture();let anchor=Instant::now();
    let cap=fixed_window_deadline(anchor,Duration::new(199,900_000_000),anchor+Duration::from_secs(30),200).unwrap();
    // These scalar samples represent the clocks AFTER guard reads. No fabricated
    // live guard or authenticated wrapper is constructed by this unit test.
    assert!(check_window_time(&expected.binding,150,Duration::new(199,999_999_999),cap-Duration::from_nanos(1),cap).is_ok());
    assert!(check_window_time(&expected.binding,150,Duration::from_secs(200),cap,cap).is_err());
    assert!(check_window_time(&expected.binding,150,Duration::from_secs(201),anchor+Duration::from_millis(1),cap).is_err());
    // Guards may consume the remaining 100ms even if a concurrent clock rollback
    // makes walltime look current. The post-guard Instant still refuses.
    assert!(check_window_time(&expected.binding,150,Duration::from_secs(199),cap,cap).is_err());
}
#[test]
fn rollback_and_repeated_checks_never_renew_fixed_cap() {
    let (_,_,_,expected)=fixture();let anchor=Instant::now();
    let cap=fixed_window_deadline(anchor,Duration::new(199,500_000_000),anchor+Duration::from_secs(30),200).unwrap();
    for ms in [0,100,499] {
        assert!(check_window_time(&expected.binding,150,Duration::from_secs(151),anchor+Duration::from_millis(ms),cap).is_ok());
        assert_eq!(cap,anchor+Duration::from_millis(500));
    }
    assert!(check_window_time(&expected.binding,150,Duration::from_secs(151),cap,cap).is_err());
    assert!(check_window_time(&expected.binding,150,Duration::from_secs(149),anchor,cap).is_err());
    assert!(check_window_time(&expected.binding,99,Duration::from_secs(99),anchor,cap).is_err());
}
