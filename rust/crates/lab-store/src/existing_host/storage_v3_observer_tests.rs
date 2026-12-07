//! Test-only private transport constructor after the real response validator.
//! No production constructor, socket exchange or effects qualification is added.
use super::*;
use crate::existing_host::storage_v3_test_support::{fixture,fixture_version,prepare_fixture};

#[test]
fn v3_preparation_preserves_validated_channel_original_and_deadline() {
    let f=fixture();let raw=canonical(&f.response).unwrap();
    let request=Request {schema_version:1,profile:"fixed_tiny_preactivation_request_v1",
        nonce:f.response.nonce.clone(),command_request_sha256:f.response.command_request_sha256.clone(),
        generation:f.response.generation.clone(),activation_sha256:f.response.activation_sha256.clone(),
        target_sha256:f.response.target_sha256.clone()};
    validate_enrollment(&f.client).unwrap();
    let observed=validate_response(&raw,&request,&f.client,100,110).unwrap();
    let source=FreshObservation {response:observed,bytes:raw.clone(),expires:Instant::now()+FRESHNESS};
    let prepared=prepare_fixture(source).unwrap();
    assert!(prepared.is_fresh());
    assert_eq!(prepared.report().attribution.collector_response_sha256,sagrada_lab::sha256(&raw));
    assert!(!prepared.report().operationally_qualified);
    crate::existing_host::validate_storage_preparation_original_v3(prepared.original_bytes()).unwrap();
    crate::existing_host::storage_v3_test_support::assert_unfinalized_window_selection_refuses(prepared);
    let expired=FreshObservation {response:validate_response(&raw,&request,&f.client,100,110).unwrap(),
        bytes:raw,expires:Instant::now()-Duration::from_secs(1)};
    assert!(prepare_fixture(expired).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn native_v3_uses_the_same_channel_validation_and_expiry() {
    let mut f=fixture_version(3);
    let old=STANDARD.decode(&f.response.originals["physical_journal"].body_base64).unwrap();
    let mut native:serde_json::Value=serde_json::from_slice(&old).unwrap();
    native["schema_version"]=serde_json::json!(3);
    native["profile"]=serde_json::json!("fixed_tiny_storage_observation_v3");
    native["physical_volumes"]=serde_json::json!({"status":"unavailable",
        "code":"physical_volume_observation_unavailable","first":null,"last":null});
    let update=|r:&mut ObservedResponse,n:&serde_json::Value| {
        let bytes=canonical(n).unwrap();r.originals.insert("physical_journal".into(),Original {
            sha256:sagrada_lab::sha256(&bytes),bytes:bytes.len() as u64,body_base64:STANDARD.encode(bytes)});
    };
    update(&mut f.response,&native);
    let request=Request {schema_version:1,profile:"fixed_tiny_preactivation_request_v1",
        nonce:f.response.nonce.clone(),command_request_sha256:f.response.command_request_sha256.clone(),
        generation:f.response.generation.clone(),activation_sha256:f.response.activation_sha256.clone(),
        target_sha256:f.response.target_sha256.clone()};
    let raw=canonical(&f.response).unwrap();
    validate_enrollment(&f.client).unwrap();
    let observed=validate_response(&raw,&request,&f.client,100,110).unwrap();
    let source=FreshObservation {response:observed,bytes:raw.clone(),expires:Instant::now()+FRESHNESS};
    let prepared=prepare_fixture(source).unwrap();assert!(prepared.is_fresh());
    assert_eq!(prepared.report().attribution.native_original_sha256,f.response.originals["physical_journal"].sha256);
    let source=FreshObservation {response:validate_response(&raw,&request,&f.client,100,110).unwrap(),
        bytes:raw,expires:Instant::now()-Duration::from_secs(1)};
    assert!(prepare_fixture(source).is_err());
    let mut old_client=serde_json::to_value(&f.client).unwrap();old_client["schema_version"]=serde_json::json!(2);
    old_client["profile"]=serde_json::json!("fixed_tiny_collector_client_v2");
    let old_client:ClientEnrollment=serde_json::from_value(old_client).unwrap();
    assert!(validate_response(&canonical(&f.response).unwrap(),&request,&old_client,100,110).is_err());
    f.response.schema_version=2;f.response.profile="fixed_tiny_preactivation_response_v2".into();
    assert!(validate_response(&canonical(&f.response).unwrap(),&request,&old_client,100,110).is_err());
    f.response.schema_version=3;f.response.profile="fixed_tiny_preactivation_response_v3".into();
    native["physical_volumes"]["invented"]=serde_json::json!(true);update(&mut f.response,&native);
    assert!(validate_response(&canonical(&f.response).unwrap(),&request,&f.client,100,110).is_err());
    native.as_object_mut().unwrap().remove("physical_volumes");native["schema_version"]=serde_json::json!(2);
    native["profile"]=serde_json::json!("fixed_tiny_storage_observation_v2");update(&mut f.response,&native);
    f.response.originals.remove("canonical_storage");
    f.response.findings.canonical_storage=Finding {status:FindingStatus::Unavailable,
        code:"canonical_storage_observation_unavailable".into(),original_roles:vec![]};
    assert!(validate_response(&canonical(&f.response).unwrap(),&request,&f.client,100,110).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn collector4_native3_preparation_and_historical_replay_preserve_expiry() {
    let f=fixture_version(4);let raw=canonical(&f.response).unwrap();
    let request=Request {schema_version:1,profile:"fixed_tiny_preactivation_request_v1",
        nonce:f.response.nonce.clone(),command_request_sha256:f.response.command_request_sha256.clone(),
        generation:f.response.generation.clone(),activation_sha256:f.response.activation_sha256.clone(),target_sha256:f.response.target_sha256.clone()};
    let observed=validate_response(&raw,&request,&f.client,100,110).unwrap();
    let prepared=prepare_fixture(FreshObservation {response:observed,bytes:raw.clone(),expires:Instant::now()+FRESHNESS}).unwrap();
    crate::existing_host::validate_storage_preparation_original(prepared.original_bytes()).unwrap();
    assert!(!prepared.report().operationally_qualified);
    let expired=FreshObservation {response:validate_response(&raw,&request,&f.client,100,110).unwrap(),bytes:raw,expires:Instant::now()-Duration::from_secs(1)};
    assert!(prepare_fixture(expired).is_err());
    let mut changed:serde_json::Value=serde_json::from_slice(prepared.original_bytes()).unwrap();
    let mut response:serde_json::Value=serde_json::from_str(changed["collector_response_json"].as_str().unwrap()).unwrap();
    response["findings"]["worker_service"]=serde_json::Value::Null;
    changed["collector_response_json"]=serde_json::json!(String::from_utf8(canonical(&response).unwrap()).unwrap());
    assert!(crate::existing_host::validate_storage_preparation_original(&canonical(&changed).unwrap()).is_err());
}

#[cfg(all(target_os="linux",target_arch="x86_64"))]
#[test]
fn collector5_storage_retains_and_rederives_resource_pair_without_admission() {
    use serde_json::{json,Value};
    let mut f=fixture_version(5);
    let packet:Value=serde_json::from_slice(include_bytes!("../../tests/fixtures/collector5/observed.json")).unwrap();
    let raw=STANDARD.decode(packet["response"]["originals"]["host_resources_original"]["body_base64"].as_str().unwrap()).unwrap();
    let mut resource:Value=serde_json::from_slice(&raw).unwrap();
    // Synthetic fixture rebinding only; no retained live source is modified.
    for phase in ["host_first","host_last"] {
        resource[phase]["boot_id_base64"]=json!(STANDARD.encode(format!("{}\n",f.response.boot_id)));
    }
    let mut report:Value=serde_json::from_slice(&STANDARD.decode(packet["response"]["originals"]["host_resources_inspection"]["body_base64"].as_str().unwrap()).unwrap()).unwrap();
    for phase in ["host_first","host_last"] {report[phase]["boot_id"]=json!(f.response.boot_id);}
    report["started_monotonic_ns"]=json!(102);report["completed_monotonic_ns"]=json!(103);
    let resource_bytes=canonical(&resource).unwrap();
    report["source_body_sha256"]=json!(sagrada_lab::sha256(&resource_bytes));report["source_body_bytes"]=json!(resource_bytes.len());
    let put=|r:&mut ObservedResponse,role:&str,bytes:&[u8]| {r.originals.insert(role.into(),Original {
        sha256:sagrada_lab::sha256(bytes),bytes:bytes.len() as u64,body_base64:STANDARD.encode(bytes)});};
    put(&mut f.response,"host_resources_original",&resource_bytes);
    put(&mut f.response,"host_resources_inspection",&canonical(&report).unwrap());
    f.response.findings.host_resources=Some(Finding {status:FindingStatus::Matched,code:"host_resources_observed".into(),
        original_roles:vec!["host_resources_original".into(),"host_resources_inspection".into()]});
    let request=Request {schema_version:1,profile:"fixed_tiny_preactivation_request_v1",
        nonce:f.response.nonce.clone(),command_request_sha256:f.response.command_request_sha256.clone(),
        generation:f.response.generation.clone(),activation_sha256:f.response.activation_sha256.clone(),target_sha256:f.response.target_sha256.clone()};
    let raw=canonical(&f.response).unwrap();
    let observed=validate_response(&raw,&request,&f.client,100,110).unwrap();
    let expiry=Instant::now()+FRESHNESS;
    let prepared=prepare_fixture(FreshObservation {response:observed,bytes:raw.clone(),expires:expiry}).unwrap();
    let original=prepared.original_bytes();
    let result=crate::existing_host::validate_storage_preparation_original(original).unwrap();
    assert_eq!(result.schema_version,3);assert!(!result.operationally_qualified&&!result.canonical_transition&&!result.physical_capacity_reserved);
    assert_eq!(result.attribution.collector_response_sha256,sagrada_lab::sha256(&raw));
    let stored:Value=serde_json::from_slice(original).unwrap();
    assert_eq!(stored["collector_response_json"].as_str().unwrap().as_bytes(),raw);
    let changed_response=|r:Value| {let mut o=stored.clone();o["collector_response_json"]=json!(String::from_utf8(canonical(&r).unwrap()).unwrap());canonical(&o).unwrap()};
    let base:Value=serde_json::from_slice(&raw).unwrap();
    for mutation in ["null","missing","extra","projection","source","interval","boot"] {
        let mut r=base.clone();
        match mutation {
            "null"=>r["findings"]["host_resources"]=Value::Null,
            "missing"=>{r["findings"].as_object_mut().unwrap().remove("host_resources");},
            "extra"=>r["originals"]["unknown"]=r["originals"]["host_resources_original"].clone(),
            _=>{
                let mut p=report.clone();
                if mutation=="source" {
                    let mut s=resource.clone();s["processes"]["docker"]["identity"]["start_ticks"]=json!(77);
                    let b=canonical(&s).unwrap();r["originals"]["host_resources_original"]=json!({"sha256":sagrada_lab::sha256(&b),"bytes":b.len(),"body_base64":STANDARD.encode(&b)});
                    p["source_body_sha256"]=json!(sagrada_lab::sha256(&b));p["source_body_bytes"]=json!(b.len());
                } else if mutation=="interval" {p["completed_monotonic_ns"]=json!(111);}
                else if mutation=="boot" {p["host_last"]["boot_id"]=json!("99999999-9999-9999-9999-999999999999");}
                else {p["dispatch_authority"]=json!(true);}
                let b=canonical(&p).unwrap();r["originals"]["host_resources_inspection"]=json!({"sha256":sagrada_lab::sha256(&b),"bytes":b.len(),"body_base64":STANDARD.encode(b)});
            }
        }
        assert!(crate::existing_host::validate_storage_preparation_original(&changed_response(r)).is_err(),"{mutation}");
    }
    let expired=FreshObservation {response:validate_response(&raw,&request,&f.client,100,110).unwrap(),bytes:raw,expires:Instant::now()-Duration::from_secs(1)};
    assert!(prepare_fixture(expired).is_err());
}
