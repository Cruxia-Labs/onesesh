//! Pure sender/response join checks only: no test constructs a custody token.
use super::*;
fn fixture()->ObservedResponse{
    let finding=|code:&str,roles:Vec<&str>|json!({"status":"matched","code":code,"original_roles":roles});
    let absent=json!({"status":"unavailable","code":"not_observed","original_roles":[]});
    let config="/etc/onesesh-tiny-host-v2.json";
    let mut originals=serde_json::Map::new();
    for (role,value) in [
        ("coordinator_peer",json!({"fixture":"metadata only"})),
        ("worker_manifest",json!({"schema_version":2,"profile":"fixed_worker_service_release_v2","access":"start-and-collect","image_id":tiny_release::MIXED_IMAGE,"files":{config:{"sha256":"6".repeat(64)}}})),
        ("worker_files",json!({"files":{config:{"sha256":"6".repeat(64)}}})),
        ("image_original",json!([])),("image_inspection",json!({})),
        ("worker_service_original",json!({})),("worker_service_inspection",json!({}))]{
        let raw=record(&value).unwrap();originals.insert(role.into(),json!({"sha256":hash(&raw),"bytes":raw.len(),"body_base64":STANDARD.encode(raw)}));
    }
    serde_json::from_value(json!({"schema_version":5,"profile":"fixture","nonce":"n","command_request_sha256":"1".repeat(64),"generation":"g","activation_sha256":"2".repeat(64),"target_sha256":"3".repeat(64),"collector_configuration_sha256":"4".repeat(64),"collector_release_sha256":"5".repeat(64),"boot_id":"b","started_monotonic_ns":1,"completed_monotonic_ns":2,
        "findings":{"physical_journal":absent,"canonical_storage":absent,"operating_window":absent,
        "coordinator_peer":finding("enrolled_main_process_observed",vec!["coordinator_peer"]),
        "service_package":finding("protected_package_observed",vec!["worker_manifest","worker_files"]),
        "image":finding("image_configuration_matched",vec!["image_original","image_inspection"]),
        "worker_service":finding("worker_service_configuration_matched",vec!["worker_service_original","worker_service_inspection"])},"originals":originals})).unwrap()
}
fn check(r:&ObservedResponse)->Result<(),LabError>{join(r,&"1".repeat(64),"g",&"2".repeat(64),&"3".repeat(64),&"6".repeat(64),false)}
#[test]
fn paired_target_join_requires_all_runtime_evidence_and_exact_attribution(){
    assert!(check(&fixture()).is_ok());
    for i in 0..12{
        let mut r=fixture();
        match i{
            0=>r.schema_version=4,1=>r.command_request_sha256="7".repeat(64),2=>r.generation="other".into(),
            3=>r.activation_sha256="7".repeat(64),4=>r.target_sha256="7".repeat(64),
            5=>r.findings.service_package.status=FindingStatus::Unavailable,
            6=>r.findings.image.status=FindingStatus::Mismatch,
            7=>r.findings.worker_service=None,
            8=>r.findings.worker_service.as_mut().unwrap().code="wrong".into(),
            9=>r.findings.coordinator_peer.original_roles.clear(),
            10=>{r.originals.remove("worker_files");},
            11=>r.originals.get_mut("worker_manifest").unwrap().sha256="7".repeat(64),_=>unreachable!()}
        assert!(check(&r).is_err(),"negative {i}");
    }
}
#[test]
fn paired_target_join_rejects_package_sender_cross_binding(){
    for (role,path,value) in [
        ("worker_manifest",vec!["image_id"],json!("sha256:wrong")),
        ("worker_manifest",vec!["access"],json!("collect-only")),
        ("worker_manifest",vec!["files","/etc/onesesh-tiny-host-v2.json","sha256"],json!("8".repeat(64))),
        ("worker_files",vec!["files","/etc/onesesh-tiny-host-v2.json","sha256"],json!("8".repeat(64)))]{
        let mut r=fixture();let mut v=original(&r,role).unwrap();let mut cursor=&mut v;
        for key in path {cursor=&mut cursor[key];}*cursor=value;
        let raw=record(&v).unwrap();let p=r.originals.get_mut(role).unwrap();p.bytes=raw.len()as u64;p.sha256=hash(&raw);p.body_base64=STANDARD.encode(raw);
        assert!(check(&r).is_err());
    }
}

#[test]
fn paired_target_observation_binds_resource_request_not_activation_request(){
    let mut c=Envelope {schema_version:2,command_id:"resource-operation".into(),command_type:"authority.existing_host_enroll".into(),expected_head:None,preconditions:BTreeMap::new(),payload:json!({"policy_sha256":"9".repeat(64)})};
    let enrollment=resource_request_hash(&c).unwrap();
    let mut r=fixture();r.command_request_sha256=enrollment.clone();
    assert!(join(&r,&enrollment,"g",&"2".repeat(64),&"3".repeat(64),&"6".repeat(64),false).is_ok());
    c.command_type="attempt.consume_start".into();c.payload=json!({"attempt_id":"attempt-one","worker_id":"worker-one"});let start=resource_request_hash(&c).unwrap();
    assert_ne!(enrollment,start);
    assert!(join(&r,&start,"g",&"2".repeat(64),&"3".repeat(64),&"6".repeat(64),false).is_err());
    c.command_type="authority.activate".into();assert!(resource_request_hash(&c).is_err());
}

#[test]
fn policy_sender_joins_only_its_own_worker_package() {
    let mut response = fixture();
    let check_policy = |r: &ObservedResponse| {
        join(r, &"1".repeat(64), "g", &"2".repeat(64), &"3".repeat(64), &"6".repeat(64), true)
    };
    assert!(check_policy(&response).is_err());
    let path = "/etc/onesesh-tiny-host-policy-v1.json";
    let files = json!({path: {"sha256": "6".repeat(64)}});
    for (role, doc) in [
        ("worker_manifest", json!({"schema_version":2,"profile":"fixed_policy_worker_service_release_v1",
            "access":"start-and-collect","image_id":tiny_release::POLICY_IMAGE,"files":files})),
        ("worker_files", json!({"files":files})),
    ] {
        let raw = record(&doc).unwrap();
        let original = response.originals.get_mut(role).unwrap();
        original.bytes = raw.len() as u64;
        original.sha256 = hash(&raw);
        original.body_base64 = STANDARD.encode(raw);
    }
    assert!(check_policy(&response).is_ok());
    assert!(check(&response).is_err());
}
