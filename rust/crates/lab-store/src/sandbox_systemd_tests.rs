//! Generated pure document candidates only. No actual manager, SDK, launch,
//! credential, selector/FD custody or production enrollment is created here.
use super::*;
use serde_json::{json,Value};

fn raw(value:&Value)->Vec<u8>{lab_core::canonical_record_bytes(value).unwrap()}
fn object(bytes:&[u8])->RawObject{RawObject{raw_base64:STANDARD.encode(bytes),sha256:sagrada_lab::sha256(bytes),size_bytes:bytes.len() as u64}}
fn fp(path:&str)->Value{json!({"path":path,"sha256":"a".repeat(64)})}
fn service(name:&str,uid:u32)->Value{
    json!({"unit_name":name,"fragment":fp(&format!("/qualified/units/{name}")),"drop_in_files":[],
        "executable":fp("/qualified/bin/program"),"argv":["/qualified/bin/program","--synthetic-fixture"],
        "user":format!("fixture-{uid}"),"group":"fixture-group","uid":uid,"gid":11002})
}
fn selected()->Value{
    let pin=json!({"dev":29,"ino":1,"uid":0,"gid":0,"mode":493});
    json!({"schema_version":2,"profile":SELECTION_PROFILE,"reader_sha256":"a".repeat(64),
        "bus":{"run":pin,"directory":pin,"socket":{"dev":29,"ino":834,"uid":0,"gid":0,"mode":438},"peer":{"pid":1,"uid":0,"gid":0}},
        "daemon":service("fixture-daemon.service",11001),"sidecar":service("fixture-sidecar.service",11002)})
}
fn source_files()->Value{
    let mut pins=Vec::new();for name in V2_SOURCE_FILES.into_iter().chain(RPC_SOURCE_FILES){pins.push(fp(&format!("/qualified/source/{name}")));}
    for name in SDK_SOURCE_FILES{pins.push(fp(&format!("/qualified/dependencies/{name}")));}json!(pins)
}
fn rpc()->Value{
    let network=json!({"schema_version":1,"profile":"rust_modal_sandbox_network_policy_v1","allowed_cidrs":["127.0.0.1/32"]});
    let network_sha=sagrada_lab::sha256(&raw(&network));
    let resource=json!({"schema_version":1,"profile":"rust_modal_sandbox_resource_profile_v1","cpu_request_milli":1000,"cpu_limit_milli":1000,
        "memory_request_mib":1024,"memory_limit_mib":1024,"lifetime_seconds":60,"network_policy_sha256":network_sha});
    json!({"schema_version":1,"profile":"rust_modal_sandbox_rpc_config_v1","expected_workspace_name":"fixture-workspace","expected_workspace_id":"ac-fixture",
        "expected_client_reference_sha256":"b".repeat(64),"app_id":"ap-fixture","image_id":"im-fixture","definition_sha256":"c".repeat(64),
        "resource_profile_sha256":sagrada_lab::sha256(&raw(&resource)),"network_policy_sha256":network_sha,
        "cpu_request_milli":1000,"cpu_limit_milli":1000,"memory_request_mib":1024,"memory_limit_mib":1024,"lifetime_seconds":60,
        "entrypoint_args":["/qualified/worker"],"allowed_cidrs":["127.0.0.1/32"],"adapter_release_sha256":"d".repeat(64),
        "worker_release_sha256":"e".repeat(64),"image_manifest_sha256":"f".repeat(64),"source_sha256":{
            "rust_modal_sandbox_rpc_v1.py":"a".repeat(64),"rust_modal_sandbox_sidecar_v1.py":"a".repeat(64),
            "rust_modal_sidecar_v1.py":"a".repeat(64),"modal_rpc.py":"a".repeat(64)}})
}
fn configurations()->(Value,Value,Value){
    let c=json!({"schema_version":2,"profile":SIDECAR_PROFILE,"socket_path":"/qualified/ipc/sidecar.sock","credentials_sha256":"1".repeat(64),
        "systemd":selected(),"release_files":source_files(),"source_directory":"/qualified/source","dependencies_directory":"/qualified/dependencies","rpc":rpc()});
    let mut r=json!({"schema_version":2,"profile":RUNTIME_PROFILE,
        "input_sha256":{"sidecar_config":sagrada_lab::sha256(&raw(&c)),"enrollment":"2".repeat(64),"allocation":"3".repeat(64),"definition":"c".repeat(64)},
        "systemd":selected(),"release_files":source_files(),"ingress_files":[fp("/qualified/bin/labd")],"ingress_listener":"127.0.0.1:9443",
        "ingress_certificate_sha256":"4".repeat(64),"ingress_key_sha256":"5".repeat(64),"ingress_tls_config_sha256":"6".repeat(64),
        "operational_verifier":null,"source_directory":"/qualified/source","dependencies_directory":"/qualified/dependencies"});
    let ingress=json!({"files":r["ingress_files"],"listener":r["ingress_listener"],"certificate_sha256":r["ingress_certificate_sha256"],
        "key_sha256":r["ingress_key_sha256"],"tls_config_sha256":r["ingress_tls_config_sha256"]});
    let rpc=&c["rpc"];
    let d=json!({"schema_version":1,"profile":core::PROFILE,"generation":"fixture-generation","handoff_id":null,"activation_id":null,
        "source_inventory_sha256":"7".repeat(64),"budget_id":"fixture-budget","released_authority_nano_usd":1000,
        "retained_spent_floor_nano_usd":"0","retained_hold_floor_nano_usd":"0","maximum_reservation_nano_usd":100,"aggregate_reservation_nano_usd":300,
        "valid_from_unix_seconds":1,"valid_until_unix_seconds":60,"numerical_release_sha256":rpc["adapter_release_sha256"],
        "target":{"sender_config_sha256":sagrada_lab::sha256(&raw(rpc)),"deployment_sha256":"8".repeat(64),"sandbox":{"app_id":rpc["app_id"],"image_id":rpc["image_id"],
            "definition_sha256":rpc["definition_sha256"],"resource_profile_sha256":rpc["resource_profile_sha256"],"lifetime_seconds":rpc["lifetime_seconds"],"network_policy_sha256":rpc["network_policy_sha256"]},
            "worker_release_sha256":rpc["worker_release_sha256"],"image_manifest_sha256":rpc["image_manifest_sha256"],"resource_profile_sha256":rpc["resource_profile_sha256"],
            "output_checker_sha256":"9".repeat(64),"resource_class":"cpu","outputs":[]},
        "installed_config_sha256":sagrada_lab::sha256(&raw(rpc)),"account_workspace_id":"ac-fixture","client_reference_sha256":rpc["expected_client_reference_sha256"],
        "ingress_binding_sha256":sagrada_lab::sha256(&raw(&ingress)),"allocation_record_sha256":"3".repeat(64)});
    r["input_sha256"]["enrollment"]=json!(sagrada_lab::sha256(&raw(&d)));(r,c,d)
}
fn launch(pid:u32)->LaunchOriginal{
    let properties=["Id","Names","LoadState","ActiveState","SubState","FragmentPath","DropInPaths","Transient","InvocationID","MainPID","ExecStart","User","Group","Type"];
    let methods=[("name_owner_method","GetConnectionUnixProcessID"),("name_owner_method","GetConnectionUnixUser")];
    let order=methods.into_iter().chain(properties.into_iter().map(|p|("property",p))).chain(properties.into_iter().map(|p|("property",p))).chain(methods);
    LaunchOriginal{main_pid:pid,invocation_id_hex:"ab".repeat(16),private_originals:order.map(|(kind,name)|ManagerOriginal{
        operation_kind:kind.into(),operation_name:name.into(),stdout:object(b"synthetic custody bytes, not manager semantics"),stderr:object(b""),exit_code:Some(0),complete:true,child_reaped:true,
    }).collect()}
}
fn source()->SystemdSourceV2{
    let (r,c,d)=configurations();let rb=raw(&r);let cb=raw(&c);let db=raw(&d);
    let selector=raw(&json!({"schema_version":2,"profile":crate::systemd_selector::PROFILE,"runtime_sha256":sagrada_lab::sha256(&rb),
        "sidecar_config_sha256":sagrada_lab::sha256(&cb),"enrollment_command_sha256":null}));
    SystemdSourceV2{schema_version:2,profile:SOURCE_PROFILE.into(),boot_id:"01234567-89ab-cdef-0123-456789abcdef".into(),selector_sha256:sagrada_lab::sha256(&selector),
        runtime_sha256:sagrada_lab::sha256(&rb),selector_original:object(&selector),runtime_original:object(&rb),sidecar_config_original:object(&cb),enrollment_original:object(&db),
        input_sha256:serde_json::from_value(r["input_sha256"].clone()).unwrap(),systemd:serde_json::from_value(r["systemd"].clone()).unwrap(),daemon:launch(42),sidecar:launch(43),
        release_files:serde_json::from_value(r["release_files"].clone()).unwrap(),ingress_files:serde_json::from_value(r["ingress_files"].clone()).unwrap(),
        ingress_binding_sha256:d["ingress_binding_sha256"].as_str().unwrap().into()}
}
#[test]
fn pure_configs_roundtrip_without_acquiring_source_or_private_inputs(){
    let (r,c,d)=configurations();let rb=raw(&r);let cb=raw(&c);
    let runtime=decode_runtime(&rb).unwrap();let sidecar=decode_sidecar(&cb).unwrap();
    validate_config_pair(&runtime,&sidecar,&sagrada_lab::sha256(&cb)).unwrap();
    validate_document_pair(&runtime,&sidecar,&serde_json::from_value(d).unwrap()).unwrap();
    assert_eq!(encode(&runtime,CONFIG_LIMIT).unwrap(),rb);assert_eq!(encode(&sidecar,CONFIG_LIMIT).unwrap(),cb);
}
#[test]
fn exact_fields_duplicates_versions_and_noncanonical_records_are_refused(){
    let (r,c,_)=configurations();
    for (field,value) in [("schema_version",json!(1)),("profile",json!("fixed_modal_sandbox_runtime_v1")),("sidecar_pid",json!(43)),("selector_sha256",json!("a".repeat(64)))]{
        let mut bad=r.clone();bad[field]=value;assert!(decode_runtime(&raw(&bad)).is_err());
    }
    let mut bad=c.clone();bad["daemon_pid"]=json!(42);assert!(decode_sidecar(&raw(&bad)).is_err());
    let mut bad=c.clone();bad.as_object_mut().unwrap().remove("credentials_sha256");assert!(decode_sidecar(&raw(&bad)).is_err());
    let text=String::from_utf8(raw(&c)).unwrap();let duplicate=text.replacen("\"credentials_sha256\":",&format!("\"credentials_sha256\":\"{}\",\"credentials_sha256\":","1".repeat(64)),1);
    assert!(decode_sidecar(duplicate.as_bytes()).is_err());
    let mut noncanonical=raw(&c);noncanonical.push(b'\n');assert!(decode_sidecar(&noncanonical).is_err());
    assert!(decode_runtime(&vec![b' ';CONFIG_LIMIT+1]).is_err());
}
#[test]
fn bare_app_prefix_is_refused_matching_unchanged_python_rpc_identifier(){
    let (_,mut c,_)=configurations();c["rpc"]["app_id"]=json!("ap-");
    assert!(decode_sidecar(&raw(&c)).is_err());
}
#[test]
fn bare_image_prefix_is_refused_matching_unchanged_python_rpc_identifier(){
    let (_,mut c,_)=configurations();c["rpc"]["image_id"]=json!("im-");
    assert!(decode_sidecar(&raw(&c)).is_err());
}
#[test]
fn eager_contracts_import_is_a_required_application_source_pin(){
    let (_,mut c,_)=configurations();c["release_files"].as_array_mut().unwrap().retain(|p|!p["path"].as_str().unwrap().ends_with("/contracts.py"));
    assert!(decode_sidecar(&raw(&c)).is_err());
}
#[test]
fn eager_modal_wire_import_is_a_required_application_source_pin(){
    let (_,mut c,_)=configurations();c["release_files"].as_array_mut().unwrap().retain(|p|!p["path"].as_str().unwrap().ends_with("/modal_wire.py"));
    assert!(decode_sidecar(&raw(&c)).is_err());
}
#[test]
fn v2_larger_finite_inventory_retains_one_mib_body_bound_and_legacy_rpc_map(){
    for count in [1407,2048]{
        let (mut r,mut c,_)=configurations();
        while c["release_files"].as_array().unwrap().len()<count{
            let index=c["release_files"].as_array().unwrap().len();
            c["release_files"].as_array_mut().unwrap().push(fp(&format!("/qualified/dependencies/selected-{index}.py")));
        }
        let sidecar_raw=raw(&c);let sidecar_sha=sagrada_lab::sha256(&sidecar_raw);
        r["release_files"]=c["release_files"].clone();r["input_sha256"]["sidecar_config"]=json!(sidecar_sha);
        let runtime=decode_runtime(&raw(&r)).unwrap();let sidecar=decode_sidecar(&sidecar_raw).unwrap();
        assert!(validate_config_pair(&runtime,&sidecar,&sidecar_sha).is_ok());
        if count==2048{
            c["release_files"].as_array_mut().unwrap().push(fp("/qualified/dependencies/unselected-extra.py"));
            r["release_files"]=c["release_files"].clone();
            assert!(decode_sidecar(&raw(&c)).is_err());assert!(decode_runtime(&raw(&r)).is_err());
        }
    }
}
#[test]
fn exact_new_launcher_sdk_closures_and_cross_process_file_joins_are_required(){
    let (r,c,_)=configurations();let runtime=decode_runtime(&raw(&r)).unwrap();
    for name in V2_SOURCE_FILES.into_iter().chain(RPC_SOURCE_FILES).chain(SDK_SOURCE_FILES){
        let mut bad=c.clone();bad["release_files"].as_array_mut().unwrap().retain(|p|!p["path"].as_str().unwrap().ends_with(name));
        assert!(decode_sidecar(&raw(&bad)).is_err(),"required closure member {name}");
    }
    let mut changed=c.clone();changed["release_files"][0]["sha256"]=json!("b".repeat(64));let changed_raw=raw(&changed);
    let sidecar=decode_sidecar(&changed_raw).unwrap();assert!(validate_config_pair(&runtime,&sidecar,&sagrada_lab::sha256(&changed_raw)).is_err());
    let mut extra=c.clone();extra["rpc"]["source_sha256"]["rust_modal_sandbox_sidecar_v2.py"]=json!("a".repeat(64));assert!(decode_sidecar(&raw(&extra)).is_err());
    let mut changed=c.clone();changed["rpc"]["source_sha256"]["modal_rpc.py"]=json!("b".repeat(64));assert!(decode_sidecar(&raw(&changed)).is_err());
}
#[test]
fn source_candidates_retain_control_originals_but_are_not_manager_or_runtime_proof(){
    let original=source();let encoded=encode(&original,SOURCE_LIMIT).unwrap();let decoded=decode_source_candidate(&encoded).unwrap();
    assert_eq!(decoded.daemon.private_originals.len(),32);assert_eq!(decoded.sidecar.private_originals.len(),32);
    let (r,_,_)=configurations();assert_eq!(decoded.runtime_original.bytes(CONFIG_LIMIT).unwrap(),raw(&r));
    // Deliberately synthetic raw manager bytes prove this is a candidate codec,
    // not a public constructor for the later authentic runtime/ObservedUnit.
    assert_eq!(decoded.daemon.private_originals[0].stdout.bytes(32*1024).unwrap(),b"synthetic custody bytes, not manager semantics");
    let mut changed=original.clone();changed.runtime_original.raw_base64.push('A');assert!(decode_source_candidate(&encode(&changed,SOURCE_LIMIT).unwrap()).is_err());
    let mut changed=original.clone();changed.selector_sha256="f".repeat(64);assert!(decode_source_candidate(&encode(&changed,SOURCE_LIMIT).unwrap()).is_err());
    let mut changed=original.clone();changed.daemon.private_originals.swap(0,1);assert!(decode_source_candidate(&encode(&changed,SOURCE_LIMIT).unwrap()).is_err());
    let mut changed=original;changed.boot_id="00000000-0000-0000-0000-000000000000".into();assert!(decode_source_candidate(&encode(&changed,SOURCE_LIMIT).unwrap()).is_err());
}
fn journal()->ExchangeRecordV2{
    let s=source();let (_,c,d)=configurations();let c:SidecarConfigV2=serde_json::from_value(c).unwrap();
    ExchangeRecordV2{schema_version:2,profile:JOURNAL_PROFILE.into(),request:super::super::WireRequest{schema_version:1,profile:"rust_modal_sandbox_ipc_v1".into(),phase:"identity".into(),
        exchange_nonce:"a".repeat(64),authority_generation:"fixture-generation".into(),attempt_id:String::new(),worker_id:String::new(),consumption_command_id:String::new(),consumption_sequence:0,
        deadline_monotonic_ns:1000,prepared_proto_base64:String::new(),prepared_proto_sha256:sagrada_lab::sha256(b"")},
        source_binding:SystemdSourceBindingV2{schema_version:2,profile:BINDING_PROFILE.into(),recipe_sha256:d["target"]["deployment_sha256"].as_str().unwrap().into(),
            config_sha256:d["target"]["sender_config_sha256"].as_str().unwrap().into(),sidecar_config_sha256:s.sidecar_config_original.sha256.clone(),rpc_source_sha256:c.rpc.source_sha256,
            workspace_name:"fixture-workspace".into(),process:ProcessIdentity{pid:43,uid:11002,gid:11002},source:s},
        frame_base64:String::new(),frame_sha256:sagrada_lab::sha256(b""),sent_bytes:0,io_outcome:"not_connected".into(),on_time:false,observed_monotonic_ns:Some(900),diagnostic_code:None}
}
#[test]
fn v2_journal_candidate_preserves_unknowns_and_refuses_mixed_origin_or_changed_ticket(){
    let j=journal();let bytes=encode(&j,JOURNAL_LIMIT).unwrap();let decoded=decode_journal_candidate(&bytes).unwrap();
    assert!(!decoded.on_time);assert_eq!(decoded.sent_bytes,0);
    for (field,value) in [("schema_version",json!(1)),("profile",json!("rust_owned_sandbox_exchange_v1")),("on_time",json!(true)),("frame_sha256",json!("b".repeat(64)))]{
        let mut v=serde_json::to_value(&j).unwrap();v[field]=value;let raw=serde_json::to_vec(&v).unwrap();assert!(decode_journal_candidate(&raw).is_err());
    }
    let mut v=serde_json::to_value(&j).unwrap();v["request"]["authority_generation"]=json!("other-generation");assert!(decode_journal_candidate(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut v=serde_json::to_value(&j).unwrap();v["request"]["attempt_id"]=json!("illegal-identity-attempt");assert!(decode_journal_candidate(&serde_json::to_vec(&v).unwrap()).is_err());
    let mut v=serde_json::to_value(&j).unwrap();v["source_binding"]["process"]["uid"]=json!(11001);assert!(decode_journal_candidate(&serde_json::to_vec(&v).unwrap()).is_err());
    assert!(decode_journal_candidate(&vec![b' ';JOURNAL_LIMIT+1]).is_err());
}
#[test]
fn malformed_documents_have_only_a_fixed_diagnostic_without_private_body_or_digest(){
    let (mut r,_,_)=configurations();r["PRIVATE-EXCEPTION-CANARY"]=json!("PRIVATE-CREDENTIAL-CANARY");
    let e=match decode_runtime(&raw(&r)){Err(e)=>e,Ok(_)=>panic!("unknown private field accepted")};
    assert_eq!(e,invalid());assert!(!format!("{e} {e:?}").contains("CANARY"));
}
#[test]
fn internal_v1_observation_bytes_still_use_the_exact_old_journal_shape(){
    let j=journal();let sources=serde_json::to_value(&j.source_binding.rpc_source_sha256).unwrap();
    let process=super::super::Process{pid:43,uid:11002,gid:11002};
    let binding=super::super::SourceBinding{recipe_sha256:j.source_binding.recipe_sha256.clone(),config_sha256:j.source_binding.config_sha256.clone(),
        sidecar_config_sha256:j.source_binding.sidecar_config_sha256.clone(),source_sha256:sources.clone(),workspace_name:"fixture-workspace".into(),
        process:process.clone(),boot_id:"01234567-89ab-cdef-0123-456789abcdef".into(),start_ticks:1};
    let expected=serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_owned_sandbox_exchange_v1","request":j.request,
        "source_binding":{"recipe_sha256":binding.recipe_sha256,"config_sha256":binding.config_sha256,"sidecar_config_sha256":binding.sidecar_config_sha256,
            "source_sha256":sources,"workspace_name":"fixture-workspace","process":{"pid":43,"uid":11002,"gid":11002},"boot_id":"01234567-89ab-cdef-0123-456789abcdef","start_ticks":1},
        "frame_base64":"","frame_sha256":sagrada_lab::sha256(b""),"sent_bytes":0,"io_outcome":"not_connected","on_time":false,"observed_monotonic_ns":900})).unwrap();
    let observation=super::super::SandboxObservation{request:j.request,source_binding:super::super::ObservationSource::ProcV1(binding),frame:Vec::new(),sent_bytes:0,
        io_outcome:"not_connected".into(),on_time:false,observed_monotonic_ns:Some(900),source_fault:None};
    assert_eq!(observation.record_bytes().unwrap(),expected);
    let restored=super::super::restored_exchange(&expected).unwrap();assert_eq!(restored.record_bytes().unwrap(),expected);
}
#[test]
fn new_internal_origin_cannot_serialize_as_an_old_proc_journal(){
    let j=journal();let observation=super::super::SandboxObservation{request:j.request,source_binding:super::super::ObservationSource::SystemdV2(j.source_binding),frame:Vec::new(),sent_bytes:0,
        io_outcome:"not_connected".into(),on_time:false,observed_monotonic_ns:Some(900),source_fault:None};
    let bytes=observation.record_bytes().unwrap();assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap()["profile"],JOURNAL_PROFILE);
    assert!(super::super::restored_exchange(&bytes).is_err());
}
#[test]
fn unqualified_identity_capture_keeps_refused_frames_and_missing_final_clock(){
    for frame in [b"PRIVATE-COMPLETE-REFUSED-FRAME".to_vec(),vec![0,0,1]]{
        let j=journal();let capture=IdentityCapture{request:j.request,binding:j.source_binding,frame:frame.clone(),sent_bytes:17,io_outcome:"response_partial".into(),
            observed_monotonic_ns:None,fault:Some("final_clock_unavailable")};
        let observation=capture.observation().unwrap();assert!(!observation.on_time);assert!(observation.observed_monotonic_ns.is_none());
        assert_eq!(observation.source_fault.as_deref(),Some("final_clock_unavailable"));assert_eq!(observation.frame,frame);
        let bytes=capture.private_bytes().unwrap();let value:Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(STANDARD.decode(value["frame_base64"].as_str().unwrap()).unwrap(),frame);
        assert!(value["observed_monotonic_ns"].is_null());assert_eq!(value["diagnostic_code"],"final_clock_unavailable");
        assert_eq!(capture.frame,frame); // Retention borrowed the same candidate.
    }
}
fn semantic_launch(selection:&ServiceSelection,pid:u32,invocation_byte:u8,kind:&str)->LaunchOriginal{
    let mut result=launch(pid);result.invocation_id_hex=format!("{invocation_byte:02x}").repeat(16);
    for original in &mut result.private_originals{
        let (signature,data)=match original.operation_name.as_str(){
            "GetConnectionUnixProcessID"=>("u",json!([1])),"GetConnectionUnixUser"=>("u",json!([0])),
            "Id"=>("s",json!(selection.unit_name)),"Names"=>("as",json!([selection.unit_name])),"LoadState"=>("s",json!("loaded")),
            "ActiveState"=>("s",json!("active")),"SubState"=>("s",json!("running")),"FragmentPath"=>("s",json!(selection.fragment.path)),
            "DropInPaths"=>("as",json!([])),"Transient"=>("b",json!(false)),"InvocationID"=>("ay",json!(vec![invocation_byte;16])),
            "MainPID"=>("u",json!(pid)),"ExecStart"=>("a(sasbttttuii)",json!([[selection.executable.path,selection.argv,false,1,1,0,0,pid,0,0]])),
            "User"=>("s",json!(selection.user)),"Group"=>("s",json!(selection.group)),"Type"=>("s",json!(kind)),_=>panic!("closed operation"),
        };
        original.stdout=object(&raw(&json!({"type":signature,"data":data})));
    }result
}
fn semantic_source()->SystemdSourceV2{
    let mut s=source();s.daemon=semantic_launch(&s.systemd.daemon,42,1,"exec");s.sidecar=semantic_launch(&s.systemd.sidecar,43,2,"notify");s
}
fn semantic_identity()->(SystemdSourceV2,ExchangeRecordV2,core::EnrollmentDocument){
    let source=semantic_source();let mut j=journal();j.source_binding.source=source.clone();
    let d:core::EnrollmentDocument=decode(&source.enrollment_original.bytes(CONFIG_LIMIT).unwrap(),CONFIG_LIMIT).unwrap();
    let request_hash=sagrada_lab::sha256(&super::super::encoded(&j.request).unwrap());
    let empty=serde_json::to_value(object(b"")).unwrap();let token=serde_json::to_value(object(b"synthetic-token-info-original")).unwrap();
    let reply=json!({"schema_version":1,"profile":"rust_modal_sandbox_result_ipc_v1","exchange_nonce":j.request.exchange_nonce,"phase":"identity",
        "prepared_proto_sha256":sagrada_lab::sha256(b""),"state":"identity_observed","reason":"identity_observed","sandbox_id":null,"task_id":null,"provider_status":null,"exit_code":null,
        "private_original":{"schema_version":1,"profile":"rust_modal_sandbox_original_v1","frame_sha256":request_hash,"source_sha256":j.source_binding.rpc_source_sha256,
            "endpoint":"https://api.modal.com","sdk_version":"1.4.2","config_sha256":j.source_binding.config_sha256,"sidecar_config_sha256":j.source_binding.sidecar_config_sha256,
            "descriptor_sha256":super::super::PROTO,"client_reference_sha256":d.client_reference_sha256,"workspace_id":d.account_workspace_id,"workspace_name":"fixture-workspace",
            "process":{"pid":43,"uid":11002,"gid":11002},"started_monotonic_ns":800,"deadline_monotonic_ns":1000,"completed_monotonic_ns":900,
            "token_info":{"request":empty,"response":token},"operation":null,"outcome":"identity_observed"}});
    let body=raw(&reply);let mut frame=(body.len() as u32).to_be_bytes().to_vec();frame.extend(body);
    j.frame_sha256=sagrada_lab::sha256(&frame);j.frame_base64=STANDARD.encode(&frame);j.sent_bytes=super::super::encoded(&j.request).unwrap().len()+4;
    j.io_outcome="complete".into();j.on_time=true;(source,j,d)
}
#[test]
fn historical_manager_semantics_reuse_recorded_pid_and_refuse_candidate_only_stdout(){
    let source=semantic_source();let document:core::EnrollmentDocument=decode(&source.enrollment_original.bytes(CONFIG_LIMIT).unwrap(),CONFIG_LIMIT).unwrap();
    verify_source(&source,&document).unwrap();
    let mut changed=source.clone();changed.daemon.main_pid=44;assert!(verify_source(&changed,&document).is_err());
    let mut changed=source.clone();changed.daemon.invocation_id_hex="ff".repeat(16);assert!(verify_source(&changed,&document).is_err());
    let mut changed=source.clone();changed.sidecar.private_originals[0].stdout=object(br#"{"type":"u","data":[2]}"#);assert!(verify_source(&changed,&document).is_err());
    let mut changed=source;changed.daemon.private_originals[16].stdout=object(br#"{"type":"s","data":"different.service"}"#);assert!(verify_source(&changed,&document).is_err());
    let candidate=super::tests::source();assert!(verify_source(&candidate,&document).is_err());
}
#[test]
fn strict_retained_enrollment_join_is_pure_and_does_not_acquire_sdk_or_live_process_authority(){
    let (source,journal,document)=semantic_identity();let source_bytes=encode(&source,SOURCE_LIMIT).unwrap();let identity_bytes=encode(&journal,JOURNAL_LIMIT).unwrap();
    verify_enrollment_originals(&identity_bytes,&source_bytes,&document).unwrap();
    let restored=restore_exchange(&identity_bytes,&document).unwrap();assert!(restored.on_time);
    let mut other=document.clone();other.client_reference_sha256="f".repeat(64);assert!(verify_enrollment_originals(&identity_bytes,&source_bytes,&other).is_err());
    let mut changed=journal;changed.source_binding.source.boot_id="12345678-1234-1234-1234-123456789abc".into();
    assert!(verify_enrollment_originals(&encode(&changed,JOURNAL_LIMIT).unwrap(),&source_bytes,&document).is_err());
}
#[test]
fn post_io_unknown_clock_retains_a_phase_candidate_without_eligible_ack(){
    let (_,mut journal,document)=semantic_identity();journal.observed_monotonic_ns=None;journal.diagnostic_code=Some("final_clock_unavailable".into());journal.on_time=false;
    let bytes=encode(&journal,JOURNAL_LIMIT).unwrap();let restored=restore_exchange(&bytes,&document).unwrap();
    assert!(!restored.on_time);assert!(restored.observed_monotonic_ns.is_none());assert!(super::super::checked_reply_for(&document,&restored).is_err());
    assert_eq!(restored.record_bytes().unwrap(),bytes);
    journal.on_time=true;assert!(restore_exchange(&encode(&journal,JOURNAL_LIMIT).unwrap(),&document).is_err());
}
