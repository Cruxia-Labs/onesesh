//! Offline sealed-input companion. Install as lab-store/src/bin/ohio_archive_names_1427.rs
//! only in the verified successor source tree. Provider calls are absent.
#[cfg(target_os="linux")]
fn run() -> Result<(), Box<dyn std::error::Error>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use lab_artifacts::PreparedPublicationEpochV2;
    use lab_store::{Store,canonical_storage::ArchiveBootstrap,
        replacement_storage::{PausedDiskEnrollment,GpuActivationEnrollment,GpuDiskCheckpoint}};
    use serde::Deserialize;
    use serde_json::{json,Value};
    use std::io::{Read,Write};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Prepare {storage:PausedDiskEnrollment,enrollment:GpuActivationEnrollment,checkpoint:GpuDiskCheckpoint}
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bootstrap {storage:PausedDiskEnrollment,ticket:ArchiveBootstrap,stopped_database_sha256:String}
    fn epoch(e:&PreparedPublicationEpochV2)->Value {
        json!({"predecessor_sha256":e.predecessor_sha256,
               "predecessor_stable_identity_sha256":e.predecessor_stable_identity_sha256,
               "successor_sha256":sagrada_lab::sha256(&e.journal_bytes),
               "successor_stable_identity_sha256":e.successor_stable_identity_sha256,
               "journal_base64":STANDARD.encode(&e.journal_bytes)})
    }
    let args:Vec<_>=std::env::args().skip(1).collect();
    let [mode,pin]=args.as_slice() else{return Err("select prepare or bootstrap and the reviewed stdin digest".into())};
    if !matches!(mode.as_str(),"prepare"|"bootstrap") {return Err("unrecognized operation".into())}
    lab_core::validate_digest(pin)?;
    let mut raw=Vec::new();std::io::stdin().take(1024*1024+1).read_to_end(&mut raw)?;
    if raw.len()>1024*1024 || sagrada_lab::sha256(&raw)!=*pin {return Err("stopped selection differs".into())}
    let input=lab_core::decode_record_json(&raw)?;
    let out=if mode=="prepare" {
        let p:Prepare=serde_json::from_value(input)?;
        let expected=p.checkpoint.database.tip.clone();
        if p.checkpoint.preparation_name_recovery.is_some() || expected.sequence!=1427 ||
            expected.head!="99f1a653690d54a3f1045af18b2eb2c2a8f7862072978b0ad931245d40686cc2" {
            return Err("wrong pre-expansion cut".into())
        }
        let store=Store::open_olmo_gpu_activation_disk_clone(p.storage,p.enrollment,p.checkpoint)?;
        let cut=store.prepare_ohio_1427_archive_names(&expected,1184)?;
        json!({"schema":"ohio-1427-prepared-name-expansion/1","bootstrap":cut.bootstrap,
            "plan_base64":STANDARD.encode(&cut.new_plan_bytes),"artifacts":epoch(&cut.artifacts),
            "provider_private":epoch(&cut.provider_private),"legacy_private":epoch(&cut.legacy_private)})
    } else {
        let b:Bootstrap=serde_json::from_value(input)?;
        let (saved,marker)=Store::bootstrap_ohio_1427_archive_names(&b.storage,&b.ticket,&b.stopped_database_sha256)?;
        json!({"schema":"ohio-1427-retained-name-expansion/1","store":b.ticket.store,"plan":saved,"archive_marker_sha256":marker})
    };
    let mut writer=std::io::stdout().lock();
    serde_json::to_writer(&mut writer,&out)?;writer.write_all(b"\n")?;writer.flush()?;
    Ok(())
}
#[cfg(target_os="linux")]
fn main(){
    if let Err(e)=run(){eprintln!("{e}"); std::process::exit(1)}
}
#[cfg(not(target_os="linux"))]
fn main(){eprintln!("Linux enrolled clone required");std::process::exit(1);}
