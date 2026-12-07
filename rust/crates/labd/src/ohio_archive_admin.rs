#[cfg(target_os="linux")]
pub(super) fn command() -> Result<(), Box<dyn std::error::Error>> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    
    use lab_store::{Store,canonical_storage::ArchiveBootstrap,
        replacement_storage::{PausedDiskEnrollment}};
    use serde::Deserialize;
    use serde_json::{json,Value};
    use std::io::{Read,Write};
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Prepare {storage:PausedDiskEnrollment,tip:lab_store::StoreInfo}
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bootstrap {storage:PausedDiskEnrollment,ticket:ArchiveBootstrap,stopped_database_sha256:String}
    fn epoch(e:&lab_store::canonical_storage::PreparedNameJournal)->Value {
        json!({"predecessor_sha256":e.predecessor_sha256,
               "predecessor_stable_identity_sha256":e.predecessor_stable_identity_sha256,
               "successor_sha256":sagrada_lab::sha256(&e.journal_bytes),
               "successor_stable_identity_sha256":e.successor_stable_identity_sha256,
               "journal_base64":STANDARD.encode(&e.journal_bytes)})
    }
    let args:Vec<_>=std::env::args().skip(2).collect();
    let [mode,pin]=args.as_slice() else{return Err("select prepare or bootstrap and the reviewed stdin digest".into())};
    if !matches!(mode.as_str(),"prepare"|"bootstrap") {return Err("unrecognized operation".into())}
    lab_core::validate_digest(pin)?;
    let mut raw=Vec::new();std::io::stdin().take(1024*1024+1).read_to_end(&mut raw)?;
    if raw.len()>1024*1024 || sagrada_lab::sha256(&raw)!=*pin {return Err("stopped selection differs".into())}
    let input=lab_core::decode_record_json(&raw)?;
    let out=if mode=="prepare" {
        let p:Prepare=serde_json::from_value(input)?;
        let cut=Store::prepare_ohio_1477_archive_names(&p.storage,&p.tip)?;
        json!({"schema":"ohio-1477-prepared-name-expansion/1","bootstrap":cut.bootstrap,
            "plan_base64":STANDARD.encode(&cut.new_plan_bytes),"artifacts":epoch(&cut.artifacts),
            "provider_private":epoch(&cut.provider_private),"legacy_private":epoch(&cut.legacy_private)})
    } else {
        let b:Bootstrap=serde_json::from_value(input)?;
        let (saved,marker)={if b.stopped_database_sha256!="826c672cd7f861db4989e1c8852fb66be6082b9e9de447bf93371af021a37cdb"{return Err("wrong stopped database".into())} Store::bootstrap_ohio_1477_archive_names(&b.storage,&b.ticket)?};
        json!({"schema":"ohio-1477-retained-name-expansion/1","store":b.ticket.store,"plan":saved,"archive_marker_sha256":marker})
    };
    let mut writer=std::io::stdout().lock();
    serde_json::to_writer(&mut writer,&out)?;writer.write_all(b"\n")?;writer.flush()?;
    Ok(())
}