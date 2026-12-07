//! Immutable stage and checkpoint selection independent of wall-clock window checks.
use super::*;
use lab_artifacts::ArtifactStore;
fn invalid(message:&str)->LabError{LabError::Invalid(message.into())}
use lab_core::{olmo::{self, Campaign, Role},olmo_recovery as recovery,StateReader};

pub(crate) fn paths(reader:&impl StateReader,campaign:&Campaign,role:Role)->Result<Option<recovery::Paths>,LabError>{
    if campaign.recovery_enrollment_sha256.is_none(){return Ok(None);}
    Ok(Some(recovery::eligible(reader,campaign,role)?.paths))
}
pub(crate) fn staged_selection(r:&impl StateReader,artifacts:&ArtifactStore,c:&Campaign,role:Role,attempt:&str)
    ->Result<Value,LabError> {
    let p=paths(r,c,role)?.ok_or_else(||invalid("Missing recovered OLMo paths"))?;
    let (_,expected)=recovery::identity(c,role)?;
    if expected!=attempt{return Err(invalid("Different recovered OLMo attempt"));}
    let mut result=serde_json::json!({"scratch_writer_root":p.scratch_writer_root,"publication_root":p.publication_root});
    if matches!(role,Role::ReadUpdate2|Role::ReadUpdate3){
        let campaign=lab_core::reserved_paid::digest(c)?;
        let id=olmo::stage_id(&campaign,Role::Writer);
        let row=r.entity(&format!("olmo_stage_readback:{id}"))?.ok_or_else(||invalid("Corrected writer not collected"))?;
        let read:olmo::Readback=serde_json::from_value(row.data).map_err(storage)?;
        let stage=olmo::stage_use(r,&campaign,Role::Writer)?.ok_or_else(||invalid("Corrected writer not started"))?;
        let (exec,attempt)=recovery::identity(c,Role::Writer)?;
        if row.version!=1 || row.kind!="olmo_stage_readback" || read.stage!=stage || stage.execution_id!=exec ||
            stage.attempt_id!=attempt || read.result.size_bytes==0 || read.result.size_bytes>1024*1024{
            return Err(invalid("Incorrect retained writer result"));
        }
        let raw=artifacts.read(&read.result.sha256).map_err(storage)?;
        if raw.len() as u64!=read.result.size_bytes || sagrada_lab::sha256(&raw)!=read.result.sha256{
            return Err(invalid("Incorrect writer result bytes"));
        }
        result["checkpoint"]=checkpoint(&raw,role,&exec,&attempt,&c.publication_volume_id)?;
    }
    Ok(result)
}

fn checkpoint(raw:&[u8],role:Role,execution:&str,attempt:&str,volume:&str)->Result<Value,LabError>{
    let data=crate::olmo_workload_roles::parse(raw)?;
    let (label,update)=match role {Role::ReadUpdate2=>("boundary2",2),Role::ReadUpdate3=>("final3",3),
        _=>return Err(invalid("Not a reader"))};
    let original=&data["checkpoint_handoff"]["published"][label];
    let doc=&original["reference"];
    let entry=original["reference_id"].as_str().ok_or_else(||invalid("Missing original checkpoint reference"))?;
    lab_core::validate_digest(entry.strip_prefix("backend_checkpoint_").ok_or_else(||invalid("Invalid reference identity"))?)?;
    let objects=doc["objects"].as_array().filter(|v|v.len()==2).ok_or_else(||invalid("Incorrect checkpoint objects"))?;
    let mut bytes=0u64;let mut roles=std::collections::BTreeSet::new();
    for obj in objects {
        let size=obj["size_bytes"].as_u64().filter(|s|*s>0).ok_or_else(||invalid("Invalid checkpoint size"))?;
        bytes=bytes.checked_add(size).ok_or_else(||invalid("Checkpoint exceeds bounds"))?;
        lab_core::validate_digest(obj["sha256"].as_str().unwrap_or(""))?;
        roles.insert(obj["role"].as_str().unwrap_or(""));
    }
    if !roles.contains("manifest") || !roles.contains("payload") || bytes>=42_949_672_960 ||
        doc["volume"]!=volume || doc["execution_id"]!=execution || doc["attempt_id"]!=attempt ||
        doc["completed_updates"]!=update || doc["schema"]!="backend-checkpoint-joint/1" ||
        doc["backend"]!="modal-volume"{
        return Err(invalid("Wrong original checkpoint lineage"));
    }
    let document=lab_core::canonical_record_bytes(doc)?;
    if document.len()>32768{return Err(invalid("Original checkpoint reference too large"));}
    let mut identity=doc.as_object().cloned().ok_or_else(||invalid("Invalid checkpoint reference"))?;
    identity.remove("backend");
    let format=identity.remove("schema").ok_or_else(||invalid("Invalid checkpoint format"))?;
    identity.insert("checkpoint_format".into(),format);
    identity.get_mut("objects").and_then(Value::as_array_mut).ok_or_else(||invalid("Invalid checkpoint objects"))?
        .sort_by(|a,b|a["role"].as_str().cmp(&b["role"].as_str()));
    if entry!=format!("backend_checkpoint_{}",lab_core::reserved_paid::digest(&identity)?) {
        return Err(invalid("Writer checkpoint identity differs from original reference"));
    }
    Ok(serde_json::json!({"writer_execution_id":execution,"writer_attempt_id":attempt,"reference_id":entry,
        "reference_sha256":sagrada_lab::sha256(&document),"bytes":bytes}))
}

