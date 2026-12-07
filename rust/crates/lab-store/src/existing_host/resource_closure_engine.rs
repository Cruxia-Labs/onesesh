//! Supervised fixed-host provenance, composed only inside the owned assembly.
//! This does not claim cryptographic response authorship or generic host isolation.
use super::*;
use serde_json::Value;
use base64::{engine::general_purpose::STANDARD,Engine};
use crate::tiny_host_observer::FindingStatus;

#[derive(Debug,Serialize)]
#[serde(rename_all="snake_case")]
pub(crate) enum EngineTrustModel { ProtectedCollectorLocalChannelTrustedAdministratorKernelAndDocker }
#[derive(Debug,Serialize)]
pub(crate) struct SupervisedEngineContract {
    schema_version:u32,profile:&'static str,trust_model:EngineTrustModel,
    generation:String,boot_id:String,request_sha256:String,target_sha256:String,
    collector_release_sha256:String,collector_configuration_sha256:String,
    endpoint_original_sha256:String,endpoint_inspection_sha256:String,
    resource_original_sha256:String,image_original_sha256:String,worker_contract_sha256:String,
    endpoint_projection_version:u64,docker_pid:u64,docker_invocation_id:String,
    selected_socket_device:u64,selected_socket_inode:u64,
    limitations:[&'static str;4],
}
impl SupervisedEngineContract {
    pub(super) fn stable_boundary_digest(&self)->Result<String,LabError> {
        #[derive(Serialize)]struct Identity<'a>{schema_version:u32,profile:&'static str,trust_model:&'a EngineTrustModel,
            generation:&'a str,boot:&'a str,target:&'a str,collector_release:&'a str,collector_configuration:&'a str,
            worker_contract:&'a str,docker_pid:u64,docker_invocation:&'a str,socket_device:u64,socket_inode:u64}
        let i=Identity{schema_version:1,profile:"stable_supervised_engine_boundary_v1",trust_model:&self.trust_model,
            generation:&self.generation,boot:&self.boot_id,target:&self.target_sha256,collector_release:&self.collector_release_sha256,
            collector_configuration:&self.collector_configuration_sha256,worker_contract:&self.worker_contract_sha256,
            docker_pid:self.docker_pid,docker_invocation:&self.docker_invocation_id,socket_device:self.selected_socket_device,socket_inode:self.selected_socket_inode};
        Ok(sagrada_lab::sha256(&record(&i)?))
    }
}
fn original(r:&ObservedResponse,role:&str)->Result<Value,LabError> {
    let o=r.originals.get(role).ok_or_else(||invalid("supervised engine original missing"))?;
    need(o.bytes>0&&o.bytes<=32768&&o.body_base64.len()<=43692,"supervised engine original bound")?;
    let raw=STANDARD.decode(&o.body_base64).map_err(storage)?;
    need(raw.len()as u64==o.bytes&&STANDARD.encode(&raw)==o.body_base64&&sagrada_lab::sha256(&raw)==o.sha256,"supervised engine original identity")?;
    let value=lab_core::decode_record_json(&raw)?;need(record(&value)?==raw,"supervised engine canonical original differs")?;Ok(value)
}
/// Pure component derivation is module-private to the owning assembly; callers
/// cannot turn serialized facts into an admission guard.
pub(super) fn derive(r:&ObservedResponse,worker:&InstalledWorkerContract)->Result<SupervisedEngineContract,LabError> {
    need(r.schema_version==6,"supervised engine requires response6")?;
    worker.require_response(r)?;
    let finding=r.findings.docker_endpoint.as_ref().ok_or_else(||invalid("supervised endpoint finding missing"))?;
    need(finding.status==FindingStatus::Matched&&finding.code=="docker_endpoint_relation_observed"
        &&finding.original_roles==["docker_endpoint_original","docker_endpoint_inspection"],"supervised endpoint relation not matched")?;
    let p=original(r,"docker_endpoint_inspection")?;
    let source=original(r,"docker_endpoint_original")?;
    let image=original(r,"image_inspection")?;
    let resources=original(r,"host_resources_inspection")?;
    let version=p["schema_version"].as_u64().ok_or_else(||invalid("supervised endpoint version absent"))?;
    need((version==1||version==2)&&p["profile"]==format!("fixed_docker_endpoint_relation_inspection_v{version}")
        &&p["status"]=="matched"&&p["missing_relations"].as_array().is_some_and(Vec::is_empty)
        &&p["boot_id"]==r.boot_id&&source["boot_id"]==r.boot_id
        &&resources["host_first"]["boot_id"]==r.boot_id&&resources["host_last"]["boot_id"]==r.boot_id,
        "supervised endpoint status/boot differs")?;
    for name in ["response_authorship_independently_verified","qualified_engine_access_boundary","dispatch_authority","capacity_reserved","operationally_qualified"] {
        need(p[name]==false,"supervised component must preserve diagnostic limitations")?;
    }
    need(p["source_body_sha256"]==r.originals["docker_endpoint_original"].sha256
        &&source["image_original_sha256"]==r.originals.get("image_original").ok_or_else(||invalid("supervised image missing"))?.sha256
        &&source["resources_original_sha256"]==r.originals.get("host_resources_original").ok_or_else(||invalid("supervised resource missing"))?.sha256
        &&image["source_body_sha256"]==source["image_original_sha256"]
        &&resources["source_body_sha256"]==source["resources_original_sha256"]
        &&image["image_id"]==worker.image_id()&&image["status"]=="matched",
        "supervised cross-source image/resource join differs")?;
    let pid=p["docker_main_pid"].as_str().and_then(|x|x.parse::<u64>().ok()).ok_or_else(||invalid("supervised docker pid missing"))?;
    let invocation=p["docker_invocation_id"].as_str().ok_or_else(||invalid("supervised docker invocation missing"))?;
    need(pid>1&&resources["roles"]["docker"]["process"]["pid"]==pid
        &&resources["roles"]["docker"]["process"]["invocation_id"]==invocation,
        "supervised docker process join differs")?;
    let device=p["socket"]["device"].as_u64().filter(|x|*x>0).ok_or_else(||invalid("supervised socket device missing"))?;
    let inode=p["socket"]["inode"].as_u64().filter(|x|*x>0).ok_or_else(||invalid("supervised socket inode missing"))?;
    Ok(SupervisedEngineContract {schema_version:1,profile:"owned_supervised_fixed_engine_contract_v1",
        trust_model:EngineTrustModel::ProtectedCollectorLocalChannelTrustedAdministratorKernelAndDocker,
        generation:r.generation.clone(),boot_id:r.boot_id.clone(),request_sha256:r.command_request_sha256.clone(),target_sha256:r.target_sha256.clone(),
        collector_release_sha256:r.collector_release_sha256.clone(),collector_configuration_sha256:r.collector_configuration_sha256.clone(),
        endpoint_original_sha256:r.originals["docker_endpoint_original"].sha256.clone(),endpoint_inspection_sha256:r.originals["docker_endpoint_inspection"].sha256.clone(),
        resource_original_sha256:r.originals["host_resources_original"].sha256.clone(),image_original_sha256:r.originals["image_original"].sha256.clone(),
        worker_contract_sha256:worker.stable_contract_digest()?,endpoint_projection_version:version,docker_pid:pid,docker_invocation_id:invocation.into(),
        selected_socket_device:device,selected_socket_inode:inode,
        limitations:["trusts_selected_administrator_kernel_and_docker","not_independent_response_authorship","not_competing_writer_or_backup_closure","not_capacity_reservation"]})
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn fixture()->ObservedResponse {
        let v:Value=serde_json::from_slice(include_bytes!("../../tests/fixtures/collector6/observed.json")).unwrap();
        let mut r:ObservedResponse=serde_json::from_value(v["response"].clone()).unwrap();
        // Pure composition fixture only: not accepted by the full image checker
        // and never supplied to OwnedWindowSelection or production constructors.
        let mut image=original(&r,"image_inspection").unwrap();image["status"]=json!("matched");
        put(&mut r,"image_inspection",&image);
        let mut package=worker::generated_test_fixture();
        for role in ["worker_manifest","worker_files"] {r.originals.insert(role.into(),package.originals.remove(role).unwrap());}
        r.findings.image.status=FindingStatus::Matched;r.findings.image.code="image_configuration_matched".into();
        r
    }
    fn put(r:&mut ObservedResponse,role:&str,v:&Value){
        let b=record(v).unwrap();r.originals.insert(role.into(),crate::tiny_host_observer::Original {bytes:b.len()as u64,sha256:sagrada_lab::sha256(&b),body_base64:STANDARD.encode(b)});
    }
    #[test]
    fn generated_component_retains_trust_limitations(){
        let r=fixture();let w=worker::derive(&r).unwrap();let c=derive(&r,&w).unwrap();
        assert_eq!(c.generation,r.generation);assert_eq!(c.limitations[1],"not_independent_response_authorship");
        assert_eq!(c.worker_contract_sha256,w.stable_contract_digest().unwrap());
    }
    #[test]
    fn changed_selection_or_false_diagnostic_claim_refuses(){
        for defect in ["boot","authority","source","pid","worker"] {
            let mut r=fixture();let w=worker::derive(&r).unwrap();
            if defect=="worker" {r.target_sha256="a".repeat(64);} else {
                let mut p=original(&r,"docker_endpoint_inspection").unwrap();
                match defect {"boot"=>p["boot_id"]=json!("changed"),"authority"=>p["dispatch_authority"]=json!(true),
                    "source"=>p["source_body_sha256"]=json!("a".repeat(64)),_=>p["docker_main_pid"]=json!("999")}
                put(&mut r,"docker_endpoint_inspection",&p);
            }
            assert!(derive(&r,&w).is_err(),"{defect}");
        }
    }
}
