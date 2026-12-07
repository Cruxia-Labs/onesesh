//! One installed fixed worker contract, selected by exact existing release pins.
//! Pure derivation is internal; attachment requires the SAME owned observation
//! and protected paired-target custody. No future worker PID is invented.
use super::*;
use base64::{engine::general_purpose::STANDARD,Engine};
use crate::tiny_host_observer::FindingStatus;
const SUPERVISOR:&str="774ae228380052df0169f00dde60f72dfedb613f8d58afa064b991864b490873";
const MANIFEST:&str="24bb9bf6b1b633476025ece6837b66a4bc4729410663b6099998bee385e26a10";
const CONFIG:&str="9b4de06743273614abf1e8b93e0020d68a8ec9edb7b2ab5ec665514371eb86ac";
const EXE:&str="/opt/onesesh-tiny-host-v2/774ae228380052df0169f00dde60f72dfedb613f8d58afa064b991864b490873/supervisor.pyz";
const FILES:[(&str,u64,&str);5]=[
    (EXE,120502,SUPERVISOR),
    ("/etc/onesesh-tiny-host-v2.json",442,CONFIG),
    ("/etc/systemd/system/onesesh-tiny-host-v2.socket",282,"c2f5cca16ad39208c9b1d259928773f4bc886faf6de3dfc0be394a54289c5074"),
    ("/etc/systemd/system/onesesh-tiny-host-v2@.service",808,"2aa9935474222cbb1f7cb18ea964d806076253cd51e9b4df98a1aebcd1f13917"),
    ("/etc/systemd/system/oneseshtiny.slice",135,"bed880fd41b6682eaa8398b20152943171d17b43557f99d0e3b591eab892fd24"),
];
#[derive(Debug,Serialize)]
pub(crate) struct InstalledWorkerContract {
    schema_version:u32,profile:&'static str,generation:String,boot_id:String,
    request_sha256:String,target_sha256:String,
    manifest_sha256:String,supervisor_sha256:String,configuration_sha256:String,
    image_id:&'static str,package_original_sha256:String,image_original_sha256:String,
    service_original_sha256:String,
    // These are pinned source semantics, not assertions read from a caller.
    sequence:[&'static str;6],created_inspection_retained:bool,
    user:&'static str,network_mode:&'static str,ipc_mode:&'static str,cgroup_namespace_mode:&'static str,
    readonly_root:bool,capabilities_dropped:&'static str,no_new_privileges:bool,
    tmpfs_bytes:u64,tmpfs_inodes:u64,shared_memory_bytes:u64,
    memory_bytes:u64,pids_limit:u64,nano_cpus:u64,
    maximum_journal_jobs:u64,maximum_protocol_bytes:u64,
    container_logs:&'static str,host_mounts_allowed:bool,automatic_restart:bool,
}
impl InstalledWorkerContract {
    pub(super) fn stable_contract_digest(&self)->Result<String,LabError> {
        #[derive(Serialize)]struct Descriptor<'a>{schema_version:u32,profile:&'static str,manifest:&'a str,
            supervisor:&'a str,configuration:&'a str,image:&'a str,sequence:&'a [&'static str;6],
            user:&'a str,network:&'a str,ipc:&'a str,cgroup_namespace:&'a str,readonly_root:bool,
            dropped_capabilities:&'a str,no_new_privileges:bool,tmpfs_bytes:u64,tmpfs_inodes:u64,
            shared_memory_bytes:u64,memory_bytes:u64,pids_limit:u64,nano_cpus:u64,journal_jobs:u64,
            protocol_bytes:u64,logs:&'a str,mounts:bool,restart:bool}
        let d=Descriptor{schema_version:1,profile:"stable_installed_worker_enforcement_v1",manifest:&self.manifest_sha256,
            supervisor:&self.supervisor_sha256,configuration:&self.configuration_sha256,image:self.image_id,sequence:&self.sequence,
            user:self.user,network:self.network_mode,ipc:self.ipc_mode,cgroup_namespace:self.cgroup_namespace_mode,readonly_root:self.readonly_root,
            dropped_capabilities:self.capabilities_dropped,no_new_privileges:self.no_new_privileges,tmpfs_bytes:self.tmpfs_bytes,tmpfs_inodes:self.tmpfs_inodes,
            shared_memory_bytes:self.shared_memory_bytes,memory_bytes:self.memory_bytes,pids_limit:self.pids_limit,nano_cpus:self.nano_cpus,
            journal_jobs:self.maximum_journal_jobs,protocol_bytes:self.maximum_protocol_bytes,logs:self.container_logs,mounts:self.host_mounts_allowed,restart:self.automatic_restart};
        Ok(sagrada_lab::sha256(&record(&d)?))
    }
    pub(super) fn staged_contract(&self,sender_configuration_sha256:&str)->Result<core::staged::InstalledWorkerContractV1,LabError> {
        lab_core::validate_digest(sender_configuration_sha256)?;
        Ok(core::staged::InstalledWorkerContractV1 {
            schema_version:1,profile:"installed_tiny_create_inspect_start_v1".into(),
            worker_release_sha256:self.supervisor_sha256.clone(),sender_configuration_sha256:sender_configuration_sha256.into(),
            image_id:self.image_id.into(),create_inspect_start_contract_sha256:self.stable_contract_digest()?,
            maximum_memory_bytes:self.memory_bytes,
            maximum_scratch_bytes:self.scratch_bytes()?,
            maximum_pids:u32::try_from(self.pids_limit).map_err(|_|invalid("worker pid bound overflow"))?,
        })
    }
    pub(super) fn require_response(&self,r:&ObservedResponse)->Result<(),LabError> {
        need(self.generation==r.generation&&self.boot_id==r.boot_id&&self.request_sha256==r.command_request_sha256
            &&self.target_sha256==r.target_sha256
            &&r.originals.get("image_original").is_some_and(|o|o.sha256==self.image_original_sha256),
            "installed worker/engine response differs")
    }
}
fn bytes(r:&ObservedResponse,role:&str)->Result<Vec<u8>,LabError>{
    let o=r.originals.get(role).ok_or_else(||invalid("installed contract original missing"))?;
    need(o.bytes>0&&o.bytes<=32768&&o.body_base64.len()<=43692,"installed contract original bound")?;
    let b=STANDARD.decode(&o.body_base64).map_err(storage)?;
    need(b.len()as u64==o.bytes&&sagrada_lab::sha256(&b)==o.sha256&&STANDARD.encode(&b)==o.body_base64,"installed contract original identity")?;Ok(b)
}
impl InstalledWorkerContract {
    pub(super) fn configuration_digest(&self) -> &str { &self.configuration_sha256 }
    pub(super) fn image_id(&self) -> &str { self.image_id }
    pub(super) fn memory_bytes(&self) -> u64 { self.memory_bytes }
    pub(super) fn scratch_bytes(&self) -> Result<u64, LabError> {
        self.tmpfs_bytes.checked_add(self.shared_memory_bytes)
            .ok_or_else(|| invalid("worker scratch bound overflow"))
    }
}

pub(super) fn derive(r:&ObservedResponse)->Result<InstalledWorkerContract,LabError>{
    derive_selected(r, None)
}

pub(super) fn derive_policy_worker(
    r: &ObservedResponse,
    selected_manifest_sha256: &str,
) -> Result<InstalledWorkerContract, LabError> {
    lab_core::validate_digest(selected_manifest_sha256)?;
    derive_selected(r, Some(selected_manifest_sha256))
}

fn derive_selected(r:&ObservedResponse, selected_policy_manifest: Option<&str>)->Result<InstalledWorkerContract,LabError>{
    need(matches!(r.schema_version,5|6),"installed contract requires owned response5 or6")?;
    for (f,code,roles) in [
        (&r.findings.service_package,"protected_package_observed",&["worker_manifest","worker_files"][..]),
        (&r.findings.image,"image_configuration_matched",&["image_original","image_inspection"][..]),
        (r.findings.worker_service.as_ref().ok_or_else(||invalid("installed worker service missing"))?,
            "worker_service_configuration_matched",&["worker_service_original","worker_service_inspection"][..]),
    ]{
        need(f.status==FindingStatus::Matched&&f.code==code&&f.original_roles.iter().map(String::as_str).eq(roles.iter().copied()),"installed contract finding differs")?;
        for role in roles {bytes(r,role)?;}
    }
    let raw=bytes(r,"worker_manifest")?;
    let manifest_sha256 = sagrada_lab::sha256(&raw);
    let m=lab_core::decode_record_json(&raw)?;
    need(record(&m)?==raw, "installed contract manifest encoding differs")?;
    let observed = bytes(r, "worker_files")?;
    let files = lab_core::decode_record_json(&observed)?;
    need(record(&files)? == observed
        && files["profile"] == "protected_worker_package_files_v1"
        && files["files"].as_object().is_some_and(|v| v.len() == FILES.len()),
        "installed contract package shape differs")?;
    let (supervisor_sha256, configuration_sha256, image_id) = if let Some(expected) = selected_policy_manifest {
        use crate::tiny_release::POLICY_IMAGE;
        need(r.schema_version == 6 && manifest_sha256 == expected
            && m["schema_version"] == 2 && m["profile"] == "fixed_policy_worker_service_release_v1"
            && m["access"] == "start-and-collect" && m["image_id"] == POLICY_IMAGE,
            "policy worker manifest differs from selected installation")?;
        let exe = m["supervisor_executable"].as_str().ok_or_else(|| invalid("policy worker executable missing"))?;
        let supervisor = exe.strip_prefix("/opt/onesesh-tiny-host-policy-v1/")
            .and_then(|s| s.strip_suffix("/supervisor.pyz"))
            .ok_or_else(|| invalid("policy worker executable path differs"))?;
        lab_core::validate_digest(supervisor)?;
        let config = "/etc/onesesh-tiny-host-policy-v1.json";
        let paths = [exe, config, "/etc/systemd/system/onesesh-tiny-host-policy-v1.socket",
            "/etc/systemd/system/onesesh-tiny-host-policy-v1@.service", "/etc/systemd/system/oneseshtiny.slice"];
        need(m["files"].as_object().is_some_and(|files| files.len() == paths.len()),
            "policy worker manifest file set differs")?;
        for path in paths {
            let pin = &m["files"][path];
            let sha = pin["sha256"].as_str().ok_or_else(|| invalid("policy worker file digest missing"))?;
            lab_core::validate_digest(sha)?;
            let size = pin["bytes"].as_u64().filter(|n| (1..=2*1024*1024).contains(n))
                .ok_or_else(|| invalid("policy worker file size differs"))?;
            need(pin["mode"] == "0444" && pin["uid"] == 0 && pin["gid"] == 0,
                "policy worker file custody pin differs")?;
            verify_file(&files["files"][path], size, sha)?;
        }
        need(m["files"][exe]["sha256"] == supervisor, "policy worker executable digest differs")?;
        (supervisor.to_owned(), m["files"][config]["sha256"].as_str().unwrap().to_owned(), POLICY_IMAGE)
    } else {
        need(raw.len()==1294 && manifest_sha256==MANIFEST
            && m["supervisor_executable"]==EXE && m["image_id"]==crate::tiny_release::MIXED_IMAGE,
            "installed worker release not the qualified fixed contract")?;
        for (path,size,sha) in FILES {
            verify_file(&files["files"][path], size, sha)?;
        }
        (SUPERVISOR.into(), CONFIG.into(), crate::tiny_release::MIXED_IMAGE)
    };
    // Only the reproduced, selected 24-entry policy package has the higher bound.
    let maximum_journal_jobs = if supervisor_sha256 == "7dba22cb2d9c9fa00618d257ec1f2baa0394ca1e93b97ad6d46784c331b6036b" {
        need(manifest_sha256 == "ce2425a86e27429a94d50bb651074fe46938cf01846815d0044d87549d4c7acd",
            "unexpected manifest for 24-entry worker")?;
        24
    } else {
        16
    };
    Ok(InstalledWorkerContract {schema_version:1,profile:"owned_fixed_worker_create_inspect_start_contract_v1",
        generation:r.generation.clone(),boot_id:r.boot_id.clone(),request_sha256:r.command_request_sha256.clone(),target_sha256:r.target_sha256.clone(),
        manifest_sha256,supervisor_sha256,configuration_sha256,image_id,
        package_original_sha256:r.originals["worker_files"].sha256.clone(),image_original_sha256:r.originals["image_original"].sha256.clone(),
        service_original_sha256:r.originals["worker_service_original"].sha256.clone(),
        sequence:["verify_image","retain_claim_and_slot","create_and_retain_cid","check_created_container","retain_start_intent_and_check_deadline","start_user_code"],
        created_inspection_retained:false,user:"10001:10001",network_mode:"none",ipc_mode:"private",cgroup_namespace_mode:"private",
        readonly_root:true,capabilities_dropped:"ALL",no_new_privileges:true,tmpfs_bytes:64*1024*1024,tmpfs_inodes:1024,
        shared_memory_bytes:16*1024*1024,memory_bytes:2*1024*1024*1024,pids_limit:128,nano_cpus:1_000_000_000,
        maximum_journal_jobs,maximum_protocol_bytes:24*1024*1024,container_logs:"none",host_mounts_allowed:false,automatic_restart:false})
}
fn verify_file(f: &serde_json::Value, size: u64, sha: &str) -> Result<(), LabError> {
    need(f["sha256"] == sha && f["bytes"] == size && f["mode"] == 0o444
        && f["uid"] == 0 && f["gid"] == 0
        && f["device"].as_u64().is_some_and(|v| v > 0)
        && f["inode"].as_u64().is_some_and(|v| v > 0),
        "installed contract protected file differs")
}

#[cfg(test)]
#[path="resource_closure_worker_tests.rs"]
mod tests;

#[cfg(test)]
pub(super) fn generated_test_fixture()->ObservedResponse {tests::fixture()}
