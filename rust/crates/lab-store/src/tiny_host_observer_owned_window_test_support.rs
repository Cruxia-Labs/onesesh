//! Synthetic channel seam for explicit installed-child tests only. Runs the
//! complete response validator but deliberately performs no authenticated IPC.
use super::*;
pub(crate) fn validated(client:&ClientEnrollment, response:&ObservedResponse)->Result<FreshObservation,LabError>{
    require(response.schema_version==5,"owned custody fixture requires response5")?;
    let anchor=Instant::now();let bytes=canonical(response)?;
    let request=Request {schema_version:1,profile:"fixed_tiny_preactivation_request_v1",
        nonce:response.nonce.clone(),command_request_sha256:response.command_request_sha256.clone(),
        generation:response.generation.clone(),activation_sha256:response.activation_sha256.clone(),target_sha256:response.target_sha256.clone()};
    validate_enrollment(client)?;
    let validated=validate_response(&bytes,&request,client,
        response.started_monotonic_ns.saturating_sub(1),response.completed_monotonic_ns+1)?;
    Ok(FreshObservation {response:validated,bytes,expires:anchor+FRESHNESS})
}
