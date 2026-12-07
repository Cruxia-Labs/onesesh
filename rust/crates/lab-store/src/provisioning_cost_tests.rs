//! Pure generated policy/history joins and opt-in real root file custody.
//! No test constructs a production Sender/issuer or observes a real manager.
use super::*;
use serde_json::{json, Value};
use std::os::unix::fs::PermissionsExt;

fn h(n: u8) -> String { format!("{n:02x}").repeat(32) }
fn raw_value(bytes: &[u8]) -> Value { serde_json::to_value(Raw::new(bytes)).unwrap() }
fn service(role: &str) -> Value {
    let name = format!("generated-{role}.service");
    json!({"unit_name":name,"fragment":{"path":format!("/qualified/{name}"),"sha256":h(2)},
        "drop_in_files":[],"executable":{"path":format!("/qualified/{role}"),"sha256":h(3)},
        "argv":[format!("/qualified/{role}"),"--generated"],"user":format!("fixture-{role}"),
        "group":"fixture-group","uid":if role=="owner"{11001}else{11002},"gid":11001})
}
fn launch(service: &Value, pid: u32, notify: bool) -> Value {
    let properties = ["Id","Names","LoadState","ActiveState","SubState","FragmentPath","DropInPaths",
        "Transient","InvocationID","MainPID","ExecStart","User","Group","Type"];
    let mut rows = Vec::new();
    for (kind, name) in [("name_owner_method","GetConnectionUnixProcessID"),("name_owner_method","GetConnectionUnixUser")]
        .into_iter().chain(properties.map(|p|("property",p))).chain(properties.map(|p|("property",p)))
        .chain([("name_owner_method","GetConnectionUnixProcessID"),("name_owner_method","GetConnectionUnixUser")]) {
        let (signature, data) = match name {
            "GetConnectionUnixProcessID" => ("u",json!([1])), "GetConnectionUnixUser" => ("u",json!([0])),
            "Id" => ("s",service["unit_name"].clone()), "Names" => ("as",json!([service["unit_name"]])),
            "LoadState" => ("s",json!("loaded")), "ActiveState" => ("s",json!("active")), "SubState" => ("s",json!("running")),
            "FragmentPath" => ("s",service["fragment"]["path"].clone()), "DropInPaths" => ("as",json!([])),
            "Transient" => ("b",json!(false)), "InvocationID" => ("ay",json!(vec![1;16])), "MainPID" => ("u",json!(pid)),
            "ExecStart" => ("a(sasbttttuii)",json!([[service["executable"]["path"],service["argv"],false,1,1,0,0,pid,0,0]])),
            "User" => ("s",service["user"].clone()), "Group" => ("s",service["group"].clone()),
            "Type" => ("s",json!(if notify{"notify"}else{"exec"})), _ => unreachable!(),
        };
        rows.push(json!({"operation_kind":kind,"operation_name":name,"stdout":raw_value(&record(&json!({"type":signature,"data":data})).unwrap()),
            "stderr":raw_value(b""),"exit_code":0,"complete":true,"child_reaped":true}));
    }
    json!({"main_pid":pid,"invocation_id_hex":"01".repeat(16),"private_originals":rows})
}
fn source() -> (Vec<u8>, SenderBinding) {
    source_with_extra_pins(0)
}
fn source_with_extra_pins(extra: usize) -> (Vec<u8>, SenderBinding) {
    // This admitted fixture was generated from actual Python codecs with inert
    // clients. Using its config does not import SDK or acquire account origin.
    let fixture: Value = serde_json::from_slice(include_bytes!("../../../conformance/provisioning-rpc-v1.json")).unwrap();
    let selected: Raw = serde_json::from_value(fixture["cases"][0]["config"].clone()).unwrap();
    let config_raw = selected.bytes(POLICY_MAX).unwrap(); let rpc: Value = serde_json::from_slice(&config_raw).unwrap();
    let owner = service("owner"); let sdk = service("sdk");
    let systemd = json!({"schema_version":2,"profile":"selected_systemd_sandbox_launch_v2","reader_sha256":h(4),
        "bus":{"run":{"dev":1,"ino":1,"uid":0,"gid":0,"mode":493},"directory":{"dev":1,"ino":2,"uid":0,"gid":0,"mode":493},
            "socket":{"dev":1,"ino":3,"uid":0,"gid":0,"mode":438},"peer":{"pid":1,"uid":0,"gid":0}},"daemon":owner,"sidecar":sdk});
    let mut pins = Vec::new();
    let local = ["rust_modal_provisioning_rpc_v1.py","rust_modal_sandbox_rpc_v1.py","rust_modal_sidecar_v1.py","modal_rpc.py",
        "modal_wire.py","contracts.py","__init__.py","rust_modal_provisioning_bootstrap_v1.py","rust_modal_provisioning_sidecar_v1.py",
        "rust_modal_sandbox_bootstrap_v2.py","rust_modal_sandbox_sidecar_v2.py","rust_systemd_identity_v2.py","rust_systemd_selector_v2.py"];
    for name in local {
        let sha = rpc["source_sha256"][name].as_str().map(str::to_owned).unwrap_or_else(||h(5));
        pins.push(json!({"path":format!("/qualified/research_lab/{name}"),"sha256":sha}));
    }
    for name in ["modal/client.py","modal/_grpc_client.py","modal/_utils/grpc_utils.py","modal_proto/api_pb2.py",
        "grpclib/client.py","certifi/__init__.py","certifi/core.py","certifi/cacert.pem"] {
        pins.push(json!({"path":format!("/qualified/dependencies/{name}"),"sha256":h(6)}));
    }
    for index in 0..extra {
        let path = format!("/qualified/dependencies/{}/{index:04}.py", "a".repeat(115));
        pins.push(json!({"path":path,"sha256":h(6)}));
    }
    let c = json!({"schema_version":1,"profile":"rust_modal_provisioning_sidecar_systemd_v1","socket_path":"/run/generated/sdk.sock",
        "credentials_sha256":h(7),"systemd":systemd,"release_files":pins,"source_directory":"/qualified/research_lab",
        "dependencies_directory":"/qualified/dependencies","rpc":rpc});
    let c_raw = record(&c).unwrap();
    let r = json!({"schema_version":1,"profile":"fixed_modal_provisioning_runtime_v1","sidecar_config":{"path":"/qualified/C.json","sha256":hash(&c_raw)},
        "systemd":c["systemd"],"release_files":c["release_files"]});
    let selector = json!({"schema_version":1,"profile":"fixed_modal_provisioning_bootstrap_hashes_v1","sidecar_config_sha256":hash(&c_raw)});
    let raw = record(&json!({"schema_version":1,"profile":"rust_owned_provisioning_source_v1","runtime":raw_value(&record(&r).unwrap()),
        "selector":raw_value(&record(&selector).unwrap()),"sidecar_config":raw_value(&c_raw),
        "daemon":launch(&c["systemd"]["daemon"],2_147_483_000,false),"sidecar":launch(&c["systemd"]["sidecar"],2_147_483_001,true)})).unwrap();
    let binding = SenderBinding {config_sha256:hash(&config_raw),account_reference:c["rpc"]["account_reference"].as_str().unwrap().into(),
        workspace_id:c["rpc"]["expected_workspace_id"].as_str().unwrap().into(),client_reference_sha256:c["rpc"]["expected_client_reference_sha256"].as_str().unwrap().into(),
        source_original_sha256:hash(&raw),base_repository_digest:c["rpc"]["base_repository_digest"].as_str().unwrap().into(),
        context_sha256:c["rpc"]["context_sha256"].as_str().unwrap().into()};
    (raw,binding)
}
fn policy(sender: SenderBinding) -> PolicyDocument {
    let declaration = core::Declaration::AppCreate {app_name:"generated-app".into(),environment_name:"main".into()};
    let document = core::EnrollmentDocument {schema_version:1,profile:core::PROFILE.into(),generation:"generated".into(),handoff_id:"handoff".into(),
        activation_id:"active".into(),activation_current_version:1,budget_id:"alpha".into(),released_authority_nano_usd:Money::new(1000).unwrap(),
        retained_spent_floor_nano_usd:lab_accounting::Total::try_from("3".to_owned()).unwrap(),retained_hold_floor_nano_usd:lab_accounting::Total::try_from("7".to_owned()).unwrap(),
        exposure_mapping_sha256:h(10),source_inventory_sha256:h(11),account_reference:sender.account_reference.clone(),workspace_id:Some(sender.workspace_id.clone()),
        sender_config_sha256:sender.config_sha256.clone(),cost_policy_sha256:h(12),selection:core::Selection::Provisioning{operation:core::Operation::AppCreate,declaration_sha256:core::digest(&declaration).unwrap()},
        maximum_reservation_nano_usd:Money::new(10).unwrap(),aggregate_reservation_nano_usd:Money::new(20).unwrap(),maximum_timeout_seconds:30,
        maximum_request_bytes:4096,maximum_response_bytes:Some(4096),fable_window:None, kimi_window: None,image_read_allowance:None,valid_from_unix_seconds:1,valid_until_unix_seconds:100};
    let mut template = serde_json::to_value(document).unwrap();template.as_object_mut().unwrap().remove("cost_policy_sha256");
    PolicyDocument {schema_version:1,profile:PROFILE.into(),basis:"reviewed_operating_risk_provision_v1".into(),currency:"USD".into(),document_template:template,
        declaration,sender,operation_provision_nano_usd:Money::new(8).unwrap(),unproved_tail_provision_nano_usd:Money::new(2).unwrap(),
        unproved_tails:TAILS.map(str::to_owned).to_vec(),provider_contract_sha256:hash(b"generated contract"),tariff_sha256:hash(b"generated tariff"),allocation_sha256:hash(b"generated allocation")}
}
fn stamp(size: usize) -> Stamp {Stamp {dev:1,ino:1,uid:0,gid:0,mode:libc::S_IFREG as u32|0o444,nlink:1,size:size as u64}}
fn fixture() -> (Original,core::EnrollmentDocument) {
    fixture_with_source(source())
}
fn fixture_with_source((source,sender): (Vec<u8>,SenderBinding)) -> (Original,core::EnrollmentDocument) {
    let p=policy(sender.clone());let raw=record(&p).unwrap();let (_,document)=validate(&raw,&sender).unwrap();
    let evidence=[("provider_contract",b"generated contract".as_slice()),("tariff",b"generated tariff".as_slice()),("allocation",b"generated allocation".as_slice())]
        .into_iter().map(|(role,raw)|EvidenceOriginal{role:role.into(),bytes:Raw::new(raw),stamp:stamp(raw.len())}).collect();
    (Original {schema_version:1,profile:ORIGINAL.into(),policy_path:POLICY_PATH.into(),policy:Raw::new(&raw),policy_stamp:stamp(raw.len()),evidence,
        sender_source:Raw::new(&source),sender,document_sha256:core::digest(&document).unwrap(),observed_unix_seconds:50,
        observed_monotonic_ns:100,deadline_monotonic_ns:100+FRESH_NS,provider_lifetime_bound:false,legacy_finality_established:false},document)
}

#[test]
fn pure_positive_policy_derives_self_acyclic_hash_and_preserves_original_budget_floors() {
    let (_,sender)=source();let p=policy(sender.clone());let raw=record(&p).unwrap();let (_,d)=validate(&raw,&sender).unwrap();
    assert_eq!(d.cost_policy_sha256,hash(&raw));assert_eq!(d.maximum_reservation_nano_usd.get(),10);
    assert_eq!(d.released_authority_nano_usd.get(),1000);assert_eq!(d.retained_spent_floor_nano_usd.get(),3);assert_eq!(d.retained_hold_floor_nano_usd.get(),7);
    assert!(FixedCostPolicyVerifier.qualify(&d).is_err()); // Comparison input has no installed issuer.
}
#[test]
fn closed_basis_tail_sum_currency_and_template_refuse_without_promoting_estimates() {
    let (_,sender)=source();let p=policy(sender.clone());let value=serde_json::to_value(&p).unwrap();
    for fault in 0..9 {
        let mut v=value.clone();match fault {
            0=>v["basis"]=json!("issuer_lifetime_bound"),1=>v["currency"]=json!("EUR"),2=>v["unproved_tails"]=json!([]),
            3=>v["unproved_tail_provision_nano_usd"]=json!(0),4=>v["operation_provision_nano_usd"]=json!(9),
            5=>v["document_template"]["cost_policy_sha256"]=json!(h(8)),6=>v["declaration"]["environment_name"]=json!("other"),
            7=>v["document_template"]["released_authority_nano_usd"]=json!(1.0),8=>v["authority"]=json!(true),_=>unreachable!(),}
        // Numeric-shape faults may correctly refuse at the canonical codec,
        // before the typed policy validator receives any bytes.
        assert!(record(&v).and_then(|raw|validate(&raw,&sender).map(|_|())).is_err(),"fault {fault}");
    }
    assert!(validate(b"{\"schema_version\":1,\"schema_version\":1}",&sender).is_err());
}
#[test]
fn exact_sender_account_source_context_and_core_document_are_bound() {
    let (_,sender)=source();let p=policy(sender.clone());let raw=record(&p).unwrap();
    for fault in 0..7 {let mut s=sender.clone();match fault {0=>s.config_sha256=h(19),1=>s.account_reference="other".into(),2=>s.workspace_id="other".into(),
        3=>s.client_reference_sha256=h(19),4=>s.source_original_sha256=h(19),5=>s.base_repository_digest="other".into(),6=>s.context_sha256=h(19),_=>unreachable!(),}
        assert!(validate(&raw,&s).is_err());}
    let (o,mut d)=fixture();d.generation="other".into();assert!(verify_original(&record(&o).unwrap(),&d).is_err());
}
#[test]
fn historical_replay_accepts_closed_original_without_refreshing_clock_or_source() {
    let (o,d)=fixture();let raw=record(&o).unwrap();verify_original(&raw,&d).unwrap();
    assert!(live_deadline(&raw,&d).is_err()); // Historical1970 window is not a new live proof.
    assert!(!o.provider_lifetime_bound);assert!(!o.legacy_finality_established);
    assert_eq!(encode_original(o).unwrap(), raw);
}

#[test]
fn complete_1410_file_sender_replays_with_the_bounded_artifact_codec() {
    let (original, document) = fixture_with_source(source_with_extra_pins(1389));
    assert!(record(&original).is_err(), "fixture must exceed the legacy record bound");
    let bytes = encode_original(original).unwrap();
    let mut reopened = verified_original(&bytes, &document).unwrap();
    assert_eq!((reopened.schema_version, reopened.profile.as_str()), (2, ARTIFACT_ORIGINAL));
    assert!(lab_core::decode_record_json(&bytes).is_err());
    // A v1 label cannot claim the larger allowance.
    reopened.schema_version = 1;
    reopened.profile = ORIGINAL.into();
    let relabeled = lab_core::canonical_artifact_record_bytes_v1(&serde_json::to_value(&reopened).unwrap()).unwrap();
    assert!(verify_original(&relabeled, &document).is_err());
    reopened.sender_source = Raw::new(&vec![1; 4 * 1024 * 1024]);
    assert!(encode_original(reopened).is_err(), "the envelope must still fit the artifact bound");
}
#[test]
fn replay_refuses_custody_terms_source_clock_and_false_finality_tampering() {
    let (o,d)=fixture();let value=serde_json::to_value(o).unwrap();
    for fault in 0..10 {let mut v=value.clone();match fault {
        0=>v["policy_stamp"]["uid"]=json!(11001),1=>v["evidence"][0]["bytes"]["sha256"]=json!(h(22)),
        2=>v["sender_source"]["sha256"]=json!(h(22)),3=>v["evidence"][0]["role"]=json!("allocation"),
        4=>v["provider_lifetime_bound"]=json!(true),5=>v["legacy_finality_established"]=json!(true),
        6=>v["observed_unix_seconds"]=json!(100),7=>v["deadline_monotonic_ns"]=json!(100+FRESH_NS+1),
        8=>v["policy_path"]=json!("/other"),9=>v["document_sha256"]=json!(h(22)),_=>unreachable!(),}
        assert!(verify_original(&record(&v).unwrap(),&d).is_err(),"fault {fault}");}
}
#[test]
fn self_consistent_rehashed_policy_cannot_hide_changed_manager_original() {
    let (mut o,_)=fixture();let mut source:Value=serde_json::from_slice(&o.sender_source.bytes(SOURCE_MAX).unwrap()).unwrap();
    source["sidecar"]["private_originals"][2]["complete"]=json!(false);
    o.sender_source=Raw::new(&record(&source).unwrap());o.sender.source_original_sha256=o.sender_source.sha256.clone();
    let mut p:PolicyDocument=decode(&o.policy.bytes(POLICY_MAX).unwrap(),POLICY_MAX).unwrap();p.sender=o.sender.clone();
    let raw=record(&p).unwrap();let (_,d)=validate(&raw,&o.sender).unwrap();o.policy=Raw::new(&raw);o.policy_stamp=stamp(raw.len());o.document_sha256=core::digest(&d).unwrap();
    assert!(verify_original(&record(&o).unwrap(),&d).is_err());
}
#[test]
fn image_declaration_must_match_exact_fixed_base_context_and_read_allowance() {
    let (_,sender)=source();let mut p=policy(sender.clone());
    p.declaration=core::Declaration::ImageBuildImport{app_id:"ap-generated".into(),source:core::ImageSource::Context{context_sha256:sender.context_sha256.clone(),base_repository_digest:sender.base_repository_digest.clone()},registry_secret_enrollment_sha256:Some(h(25))};
    p.document_template["selection"]=json!({"kind":"provisioning","operation":"image_build_import","declaration_sha256":core::digest(&p.declaration).unwrap()});
    p.document_template["image_read_allowance"]=json!({"maximum_reads":2,"aggregate_response_bytes":8192,"maximum_response_bytes":4096,"maximum_timeout_seconds":30});
    let raw=record(&p).unwrap();let (_,d)=validate(&raw,&sender).unwrap();assert_eq!(d.image_read_allowance.unwrap().maximum_reads,2);
    if let core::Declaration::ImageBuildImport{source,..}=&mut p.declaration{*source=core::ImageSource::Context{context_sha256:h(30),base_repository_digest:sender.base_repository_digest.clone()};}
    p.document_template["selection"]["declaration_sha256"]=json!(core::digest(&p.declaration).unwrap());
    assert!(validate(&record(&p).unwrap(),&sender).is_err());
}

#[test]
fn captured_qualification_context_is_owned_and_does_not_change_or_retain_store_writer() {
    let t=tempfile::tempdir().unwrap();let path=t.path().join("generated.db");
    let store=Store::create(&path,"generated-context").unwrap();let before=store.info().unwrap();
    let context=store.capture_cost_qualification().unwrap();assert_eq!(context.generation,before.generation);
    assert_eq!(context.archives.root(),store.private_archives.root());assert_eq!(store.info().unwrap(),before);
    drop(store);let reopened=Store::open(&path,"generated-context").unwrap();
    assert_eq!(reopened.info().unwrap(),before);drop(context);
}

#[test]
#[ignore="requires explicit isolated Linux actual uid0 generated-file custody; no fake root"]
fn linux_root_actual_nonsecret_policy_file_is_held_and_mode_replacement_links_refuse() {
    assert!(cfg!(target_os="linux"));assert_eq!(unsafe{libc::geteuid()},0);
    let t=tempfile::Builder::new().prefix("generated-risk-policy-").tempdir_in("/run").unwrap();let path=t.path().join("policy.json");
    fs::write(&path,b"generated public policy bytes").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();
    let held=hold(&path,Some(&hash(b"generated public policy bytes")),100).unwrap();held.file.check().unwrap();
    fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();assert!(held.file.check().is_err());assert!(hold(&path,None,100).is_err());
    fs::set_permissions(&path,fs::Permissions::from_mode(0o444)).unwrap();assert!(hold(&path,Some(&h(40)),100).is_err());
    let link=t.path().join("hardlink");fs::hard_link(&path,&link).unwrap();assert!(hold(&path,None,100).is_err());fs::remove_file(link).unwrap();
    let target=t.path().join("target");fs::rename(&path,&target).unwrap();std::os::unix::fs::symlink(&target,&path).unwrap();assert!(hold(&path,None,100).is_err());
}
