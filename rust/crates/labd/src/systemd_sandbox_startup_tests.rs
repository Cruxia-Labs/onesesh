//! Pure input/refusal/retention tests. No fake positive runtime, systemd, SDK,
//! Store, named-FD ownership capture, TLS listener or provider is constructed.
use super::*;
use serde_json::json;
use std::collections::BTreeMap;

fn command()->Envelope{Envelope{
    schema_version:2,command_id:"generated-startup-enrollment".into(),expected_head:None,
    preconditions:BTreeMap::new(),command_type:"remote_sandbox.enroll".into(),
    payload:json!({"recipe_sha256":"a".repeat(64)}),
}}
fn raw_command()->Vec<u8>{serde_json::to_vec(&command()).unwrap()}

#[test]
fn split_capture_api_has_no_runtime_or_manager_acquisition_before_sink_validation(){
    let _capture:unsafe fn(SystemdStartupSelection)->Result<CapturedSystemdSandbox,SystemdStartupFailure>=capture;
    let _prepare:fn(CapturedSystemdSandbox,&Cancellation)->Result<PreparedSystemdSandbox,SystemdStartupFailure>=CapturedSystemdSandbox::prepare;
    // Source-only contract guard; no fake positive kernel input or Runtime.
    let source=include_str!("systemd_sandbox_startup.rs");
    let capture_body=source.split("pub unsafe fn capture(").nth(1).unwrap()
        .split("impl CapturedSystemdSandbox").next().unwrap();
    assert!(capture_body.find("preflight(selection)").unwrap()<capture_body.find("FixedBootstrapSelector::capture").unwrap());
    assert!(capture_body.contains("NamedSystemdInputs::capture_once"));
    assert!(capture_body.contains("parse_command"));
    assert!(!capture_body.contains("inspect_systemd_v2"));
    assert!(!capture_body.contains("prepare_named"));
    assert!(!capture_body.contains("cleanup_pending_manager"));
}

#[test]
fn activation_preflight_checks_the_entire_exact_range_without_selecting_or_opening_anything(){
    for (selection,count,end) in [(SystemdStartupSelection::Ordinary,"8",11),(SystemdStartupSelection::AdministrativeEnrollment,"9",12)]{
        let mut probes=Vec::new();
        preflight_values(selection,"42",count,42,|fd|{probes.push(fd);true}).unwrap();
        assert_eq!(probes,(3..end).collect::<Vec<_>>());
        let mut probes=Vec::new();let mut selector_would_open=false;
        let refused=preflight_values(selection,"42",count,42,|fd|{probes.push(fd);fd!=4});
        if refused.is_ok(){selector_would_open=true;}
        assert!(refused.is_err());assert!(!selector_would_open);
        assert_eq!(probes,(3..end).collect::<Vec<_>>());
        // This is read-only range metadata, not actual systemd/origin evidence.
    }
}
#[test]
fn noncanonical_wrong_process_or_wrong_selected_count_refuses_before_descriptor_probe(){
    for (pid,count,actual) in [("0042","8",42),("41","8",42),("42","08",42),("42","9",42),("0","8",0),
        ("42","0",42),("42","-8",42),("42","8 ",42)]{
        let mut probed=false;
        assert!(preflight_values(SystemdStartupSelection::Ordinary,pid,count,actual,|_|{probed=true;true}).is_err());
        assert!(!probed);
    }
}
#[test]
fn separate_static_administrative_choice_cannot_be_inferred_from_a_digest(){
    assert!(enrollment_selection(SystemdStartupSelection::Ordinary,None).is_ok());
    assert!(enrollment_selection(SystemdStartupSelection::AdministrativeEnrollment,Some(&"a".repeat(64))).is_ok());
    assert!(enrollment_selection(SystemdStartupSelection::Ordinary,Some(&"a".repeat(64))).is_err());
    assert!(enrollment_selection(SystemdStartupSelection::AdministrativeEnrollment,None).is_err());
    for hash in [String::new(),"A".repeat(64),"a".repeat(63)]{
        assert!(enrollment_selection(SystemdStartupSelection::AdministrativeEnrollment,Some(&hash)).is_err());
    }
}
#[test]
fn exact_envelope_decode_is_comparison_data_only_and_does_not_apply_enrollment(){
    let raw=raw_command();let expected=sagrada_lab::sha256(&raw);
    let decoded=parse_command(&raw,&expected).unwrap();
    assert_eq!(lab_core::request_hash(&decoded).unwrap(),lab_core::request_hash(&command()).unwrap());
    assert!(decoded.preconditions.is_empty());
    let pretty=serde_json::to_vec_pretty(&command()).unwrap();
    assert!(parse_command(&pretty,&sagrada_lab::sha256(&pretty)).is_ok());
    // No source/identity/runtime object or Store exists in this codec test.
}
#[test]
fn command_hash_type_payload_and_bounds_refuse_without_an_inspector(){
    let raw=raw_command();
    for hash in [String::new(),"A".repeat(64),"a".repeat(63),"0".repeat(64)]{assert!(parse_command(&raw,&hash).is_err());}
    let mut other=command();other.command_type="session.create".into();other.payload=json!({"session_id":"generated"});
    let mut candidates=vec![serde_json::to_vec(&other).unwrap()];
    for payload in [json!({}),json!({"recipe_sha256":true}),json!({"recipe_sha256":"not-a-digest"}),
        json!({"recipe_sha256":"a".repeat(64),"issuer_authenticated":true})]{
        let mut value=command();value.payload=payload;candidates.push(serde_json::to_vec(&value).unwrap());
    }
    let mut unknown=serde_json::to_value(command()).unwrap();unknown["origin"] = json!("PRIVATE-GENERATED-CANARY");
    candidates.push(serde_json::to_vec(&unknown).unwrap());candidates.push(vec![b'x';MAX_COMMAND+1]);
    for candidate in candidates{
        let error=parse_command(&candidate,&sagrada_lab::sha256(&candidate)).unwrap_err();
        assert!(!format!("{error:?}").contains("PRIVATE-GENERATED-CANARY"));
    }
}
#[test]
fn duplicate_or_malformed_command_refuses_even_when_its_raw_hash_matches(){
    let duplicate=br#"{"schema_version":2,"command_id":"generated","command_id":"PRIVATE-GENERATED-CANARY","preconditions":{},"type":"remote_sandbox.enroll","payload":{"recipe_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#;
    for raw in [duplicate.as_slice(),b"{".as_slice(),b"[]".as_slice(),b"\xff".as_slice(),b"".as_slice()]{
        let error=parse_command(raw,&sagrada_lab::sha256(raw)).unwrap_err();
        assert!(!format!("{error:?}").contains("PRIVATE-GENERATED-CANARY"));
    }
}
#[test]
fn every_unconsumed_role_refuses_instead_of_falling_back(){
    no_remaining(&[]).unwrap();
    for role in [InputRole::WorkerTls,InputRole::SandboxRuntime,InputRole::SandboxSidecarConfig,
        InputRole::SandboxEnrollment,InputRole::SandboxAllocation,InputRole::SandboxDefinition,
        InputRole::WorkerTlsConfig,InputRole::WorkerTlsKey,InputRole::SandboxEnrollmentCommand]{
        assert!(no_remaining(&[role]).is_err());
    }
}
#[test]
fn early_failure_has_only_fixed_diagnostic_manifest_and_no_live_cleanup(){
    let failure=SystemdStartupFailure::early(Stage::ActivationPreflight);
    assert_eq!(failure.diagnostic_code(),"activation_preflight");
    assert_eq!(failure.cleanup_pending_manager().unwrap(),CleanupStatus::NothingPending);
    let parts=failure.private_parts().unwrap();assert_eq!(parts.len(),1);assert_eq!(parts[0].name(),"startup-failure");
    let manifest:serde_json::Value=serde_json::from_slice(parts[0].bytes()).unwrap();
    assert_eq!(manifest,json!({"schema_version":2,"profile":"systemd_sandbox_startup_failure_v2",
        "diagnostic_code":"activation_preflight","startup_complete":false,"parts":[]}));
    assert_eq!(format!("{failure}"),"systemd Sandbox startup refused (activation_preflight)");
    assert!(!format!("{failure:?}").contains("runtime"));
}
#[test]
fn private_manifest_has_hashes_lengths_and_fixed_names_without_original_body(){
    let source=b"PRIVATE-GENERATED-SOURCE-CANARY";
    let parts=vec![StartupPrivatePart{name:"source-original".into(),bytes:source.to_vec()}];
    let raw=failure_manifest(Stage::TlsPreparation,&parts).unwrap();
    assert!(!String::from_utf8_lossy(&raw).contains("PRIVATE-GENERATED-SOURCE-CANARY"));
    let manifest:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    assert_eq!(manifest["parts"],json!([{"name":"source-original","sha256":sagrada_lab::sha256(source),"size_bytes":source.len()}]));
    assert_eq!(manifest["startup_complete"],false);
}
#[test]
fn private_retention_names_and_byte_count_bounds_exclude_keys_and_credentials(){
    for name in ["control-worker-tls-key","sdk-credentials","arbitrary-name","../outside"]{
        let parts=[StartupPrivatePart{name:name.into(),bytes:b"generated".to_vec()}];
        assert!(bound_parts(&parts).is_err());
    }
    let empty=[StartupPrivatePart{name:"source-original".into(),bytes:Vec::new()}];assert!(bound_parts(&empty).is_err());
    let oversized=[StartupPrivatePart{name:"source-original".into(),bytes:vec![0;MAX_PRIVATE_PART+1]}];
    assert!(bound_parts(&oversized).is_err());
    let duplicate=[StartupPrivatePart{name:"source-original".into(),bytes:vec![0]},StartupPrivatePart{name:"source-original".into(),bytes:vec![1]}];
    assert!(bound_parts(&duplicate).is_err());
    let too_many:Vec<_>=(0..MAX_PRIVATE_PARTS+1).map(|_|StartupPrivatePart{name:"source-original".into(),bytes:vec![0]}).collect();
    assert!(bound_parts(&too_many).is_err());
}
