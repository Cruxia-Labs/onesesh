//! Private collector seam: generated canonical responses use the actual response
//! validator before a test can access the private freshness constructor. This is
//! not a deployed socket exchange and cannot mint a production observation.
use super::*;
use crate::existing_host::canonical_acquisition::{bind, tests::fixture};

#[test]
fn canonical_geometry_binding_uses_validated_original_and_same_deadline() {
    let (profile,plan,response)=fixture();
    let e=ClientEnrollment {schema_version:2,profile:"fixed_tiny_collector_client_v2".into(),
        socket_path:SOCKET.into(),socket_identity:FileIdentity{device:1,inode:2},
        socket_directory_identity:FileIdentity{device:1,inode:3},client_uid:11001,client_gid:11001,timeout_seconds:30,
        collector_configuration_sha256:response.collector_configuration_sha256.clone(),
        collector_release_sha256:response.collector_release_sha256.clone(),boot_id:response.boot_id.clone(),
        generation:response.generation.clone(),activation_sha256:response.activation_sha256.clone(),target_sha256:response.target_sha256.clone(),supervised_scope_selection:None};
    let request=Request {schema_version:1,profile:"fixed_tiny_preactivation_request_v1",
        nonce:response.nonce.clone(),command_request_sha256:response.command_request_sha256.clone(),
        generation:response.generation.clone(),activation_sha256:response.activation_sha256.clone(),target_sha256:response.target_sha256.clone()};
    validate_enrollment(&e).unwrap();let raw=canonical(&response).unwrap();
    let response=validate_response(&raw,&request,&e,100,110).unwrap();
    let mut actual=FreshObservation{response,bytes:raw.clone(),expires:Instant::now()+FRESHNESS};
    {
        let bound=bind(&profile,&plan,&actual).unwrap();assert!(bound.is_fresh());
        assert!(std::ptr::eq(bound.source(),&actual));assert_eq!(bound.source().original_bytes(),raw);
        assert_eq!(bound.observation().canonical_plan,plan);
        assert!(!bound.attribution().operationally_qualified);
    }
    actual.expires=Instant::now()-Duration::from_secs(1);
    assert!(bind(&profile,&plan,&actual).is_err());
}
