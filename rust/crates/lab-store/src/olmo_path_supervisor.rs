//! Trusted management path for the CPU preflight while the original GPU campaign is closed.
use crate::{read_receipt,storage,Receipt,SqlReader,Store,StorageCommitEvidence};
use lab_core::{Envelope,LabError,StateReader,Transition,olmo::Role,
               olmo_path_command::{self as command,Profile,Step},olmo_recovery::VerifiedCpu};
use lab_artifacts::ArchiveStore;
use serde_json::{json,Value};
use std::{collections::BTreeMap, path::{Path,PathBuf},time::{SystemTime,UNIX_EPOCH}};
use std::ops::Deref;

#[path="olmo_path_cpu_original.rs"]
mod original;

fn fail(s:&str)->LabError{LabError::Conflict(s.into())}
fn expect(ok:bool,s:&str)->Result<(),LabError>{if ok{Ok(())}else{Err(fail(s))}}
fn hash(bytes:&[u8])->String{sagrada_lab::sha256(bytes)}
fn pin(data:&Value)->Result<String,LabError>{Ok(hash(&lab_core::canonical_record_bytes(data)?))}

#[derive(Clone)]
pub struct Management { profile:Profile, directory:PathBuf, raw:Vec<u8>, funding_enabled:bool }
impl Deref for Management{type Target=Profile;fn deref(&self)->&Profile{&self.profile}}
impl Management{
    pub fn authorize_tranche(&mut self,raw:&[u8])->Result<(),LabError>{
        let p=lab_core::olmo_tranche::enrolled()?;
        expect(self.id()?==lab_core::olmo_path_operation::FOURTH_PROFILE &&
             lab_core::canonical_record_bytes(&serde_json::to_value(&p).map_err(storage)?)?==raw,
             "Manager-selected tranche differs from compiled enrollment")?;
        self.funding_enabled=true;Ok(())
    }
    pub fn has_tranche(&self)->bool{self.funding_enabled}
    #[cfg(target_os="linux")]
    pub fn load(path:&Path,pin:&str)->Result<Self,LabError>{
        let raw=crate::olmo_path_supervisor::manager_file(path,128*1024)?;
        let profile=decode_profile(&raw,pin)?;
        let directory=path.parent().ok_or_else(||fail("Missing management directory"))?.to_path_buf();
        Ok(Self{profile,raw,directory,funding_enabled:false})
    }
    fn archive_inputs(&self,archives:&ArchiveStore)->Result<(),LabError>{
        #[cfg(target_os="linux")]
        {
            for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3]{
                let stage=&self.campaign.stages[&role];
                for (kind,id) in [("deployment",&stage.deployment_sha256),("sender",&stage.sender_release_sha256)]{
                    let path=self.directory.join("documents").join(format!("{}-{kind}-{id}.json",role.label()));
                    let data=manager_file(&path,128*1024)?;
                    expect(hash(&data)==*id,"Source role bytes differ from campaign enrollment")?;
                    keep(archives,id,&data)?;
                }
            }
            keep(archives,&self.plan.cpu.deployment_sha256,&lab_core::canonical_record_bytes(&self.cpu_deployment)?)?;
            keep(archives,&self.id()?,&self.raw)?;
            Ok(())
        }
        #[cfg(not(target_os="linux"))]
        {let _=archives;Err(fail("Linux source placement required"))}
    }
}
fn decode_profile(raw:&[u8],expected:&str)->Result<Profile,LabError>{
    let profile:Profile=serde_json::from_slice(raw).map_err(storage)?;
    profile.verify()?;
    expect(hash(raw)==expected && profile.id()?==expected,"Wrong installed management document")?;
    Ok(profile)
}

#[cfg(target_os="linux")]
fn manager_file(p:&Path,maximum:usize)->Result<Vec<u8>,LabError>{
    use std::{os::unix::fs::{MetadataExt,OpenOptionsExt},io::Read,fs::{OpenOptions,symlink_metadata}};
    expect(p.is_absolute() && p.canonicalize().map_err(storage)?==p,"Indirect manager input")?;
    for parent in p.ancestors().skip(1){
        let m=symlink_metadata(parent).map_err(storage)?;
        expect(m.is_dir() && m.uid()==0 && m.mode()&0o022==0,"Manager directory is mutable")?;
    }
    let f=OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW|libc::O_NONBLOCK).open(p).map_err(storage)?;
    let meta=f.metadata().map_err(storage)?;
    expect(meta.is_file() && meta.uid()==0 && meta.mode()&0o022==0 && meta.nlink()==1 && meta.len()<=maximum as u64,
           "Invalid manager input placement")?;
    let mut buf=vec![];f.take(maximum as u64+1).read_to_end(&mut buf).map_err(storage)?;
    expect(buf.len()==meta.len() as usize,"Truncated manager input")?;Ok(buf)
}

fn keep(arcs:&ArchiveStore,id:&str,raw:&[u8])->Result<(),LabError>{
    expect(hash(raw)==id,"Immutable archive input differs")?;
    let returned=arcs.put(raw).map_err(storage)?;
    expect(returned.sha256==id && returned.bytes==raw.len() as u64 && arcs.read(id).map_err(storage)?==raw,
           "Private archive failed readback")
}

include!("olmo_cpu_evidence.inc");
pub(crate) struct Verified<'a>{pub management:&'a Management,proof:Option<CpuEvidence>}

impl Verified<'_>{
    pub(crate) fn transition(&self,c:&Envelope,r:&impl StateReader,generation:&str)->Result<Transition,LabError>{
        let m=self.management;
        expect(m.generation==generation,"Wrong original ledger generation")?;
        if command::validate(c)?.step==Step::ConsumeCpu{
            let now=SystemTime::now().duration_since(UNIX_EPOCH).map_err(storage)?.as_secs();
            expect(now>=m.cpu_not_before && now.checked_add(u64::from(m.plan.cpu.billable_seconds)).is_some_and(|n|n<=m.host_deadline),
                   "CPU job cannot fit the remaining operating allowance")?;
        }
        decision(m,c,r,self.proof.as_ref())
    }
}

fn check_archived(arcs:&ArchiveStore,p:&Profile)->Result<(),LabError>{
    for role in [Role::Parent,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3]{
        let stage=&p.campaign.stages[&role];
        for id in [&stage.deployment_sha256,&stage.sender_release_sha256]{
            expect(hash(&arcs.read(id).map_err(storage)?)==*id,"Missing enrolled GPU record")?;
        }
    }
    expect(hash(&arcs.read(&p.plan.cpu.deployment_sha256).map_err(storage)?)==p.plan.cpu.deployment_sha256,
           "Missing CPU deployment")
}

pub(crate) fn replay(c:&Envelope,r:&impl StateReader,arcs:&ArchiveStore,db:&rusqlite::Connection,generation:&str)
    ->Result<Transition,LabError>{
    let a=command::validate(c)?;
    let p=decode_profile(&arcs.read(&a.management_sha256).map_err(storage)?,&a.management_sha256)?;
    expect(p.generation==generation,"Wrong replay ledger")?;
    if a.step==Step::AttributeFailure{check_archived(arcs,&p)?;}
    let proof=if let Some(ref id)=a.evidence_sha256{
        let b=arcs.read(&id).map_err(storage)?;
        expect(hash(&b)==*id,"Changed original CPU record")?;
        Some(check_evidence(&p,&a,&b,arcs,db)?)
    }else{None};
    decision(&p,c,r,proof.as_ref())
}

impl Store{
    #[cfg(target_os="linux")]
    pub fn execute_olmo_path(&mut self,m:&Management,c:&Envelope)->Result<Value,LabError>{
        let a=command::validate(c)?;
        expect(c.command_id==m.action_id(a.step)? && a.management_sha256==m.id()? && self.is_olmo_campaign_disk_clone(),
               "Unenrolled management command")?;
        if let Some(old)=self.receipt(&c.command_id)?{
            expect(old.request_hash==lab_core::request_hash(c)?,"Conflicting original command")?;
            return Ok(json!({"receipt":old,"fresh_handoff":null}));
        }
        let info=self.info()?;
        expect(c.expected_head.as_ref()==Some(&info.head) && info.generation==m.generation,"Stale management command")?;
        let proof=if let Some(ref id)=a.evidence_sha256{
            let b=manager_file(&m.directory.join("collected").join(format!("{id}.json")),512*1024)?;
            expect(hash(&b)==*id,"Unverified CPU evidence file")?;
            let checked=check_evidence(m,&a,&b,&self.private_archives,&self.connection)?;
            decision(m,c,&SqlReader(&self.connection),Some(&checked))?;
            keep(&self.private_archives,&id,&b)?;
            Some(checked)
        }else{None};
        if a.step==Step::AttributeFailure{
            decision(m,c,&SqlReader(&self.connection),proof.as_ref())?;
            m.archive_inputs(&self.private_archives)?;
        }
        let verified=Verified{management:m,proof};
        let (receipt,fresh)=self.commit_bound_all_with_administrative(
            c,None,None,None,None,None,None,None,None,None,None,None,None,None,None,None,None,None,
            Some(StorageCommitEvidence::OlmoPath(&verified)),None)?;
        let effect=if fresh && a.step==Step::ConsumeCpu{
            let e=m.effect(&receipt.head)?;
            let wire=crate::sandbox::staged_transport::render(&m.cpu_deployment,"preflight",&e,&Value::Null,None)?;
            Some(json!({"schema":"olmo-path-cpu-ticket/1","effect":e,"create_sha256":hash(&wire),"consumed_head":receipt.head,
                        "consumed_start":receipt.command_id,"management_sha256":a.management_sha256,
                        "client_reference_sha256":m.client_reference_sha256,"deployment":m.cpu_deployment,
                        "not_before":m.cpu_not_before,"absolute_deadline":m.host_deadline}))
        }else{None};
        Ok(json!({"receipt":receipt,"fresh_handoff":effect}))
    }
}


impl Store{
    pub fn olmo_path_status(&self,m:&Management)->Result<Value,LabError>{
        let id=m.plan_id()?;
        let ready=self.entity(&format!("olmo_recovery_cpu_ready:{id}"))?;
        let charge=lab_core::olmo_path_operation::for_plan(&SqlReader(&self.connection),&id)?;
        let result=self.receipt(&m.action_id(Step::AcceptCpu)?)?;
        let observation=ready.as_ref().and_then(|v|v.data["proof"]["observation_sha256"].as_str());
        let receipts=[Step::AttributeFailure,Step::Enroll,Step::BindCampaign,Step::ConsumeCpu,Step::BindCpu,Step::AcceptCpu]
            .iter().map(|step|{let cid=m.action_id(*step)?;Ok((cid.clone(),self.receipt(&cid)?))})
            .collect::<Result<BTreeMap<_,_>,LabError>>()?;
        Ok(json!({"schema":"olmo-path-status/1","info":self.info()?,"management_sha256":m.id()?,"plan_sha256":id,
            "result_receipt":result,"receipts":receipts,"ready_observation_sha256":observation,
            "ready_record_sha256":ready.as_ref().map(|r|pin(&r.data)).transpose()?,
            "paths":ready.as_ref().map(|r|r.data["paths"].clone()),
            "cpu_charge":charge.as_ref().map(|v|{let mut row=json!({"attempt":v.cpu.attempt,"reserved_nano_usd":v.ledger.nominal_reservation().get(),
            "outcome_recorded":v.verified_observation.is_some() || v.failure.is_some(),"settled":v.ledger.attempts()[0].settled()});
            if let Some(f)=&v.failure {row["failure"]=json!(f);}
            row})}))
    }
}
#[cfg(test)]
mod checked_cpu_originals{
    use super::*;
    use serde_json::json;
    const EXAMPLE:&str=include_str!("qualified-cpu-wire-test.json");
    fn load()->(Value,Profile,Receipt,Value){
        let f:Value=serde_json::from_str(EXAMPLE).unwrap();
        let p:Profile=serde_json::from_value(f["profile"].clone()).unwrap();
        let r:Receipt=serde_json::from_value(f["receipt"].clone()).unwrap();
        (f.clone(),p,r,f["capture"].clone())
    }
    fn bytes(v:&Value)->Vec<u8>{lab_core::canonical_record_bytes(v).unwrap()}
    #[test] fn original_physical_cpu_response_matches_the_sdk_and_both_streams(){
        let (fixture,p,r,c)=load();p.verify().unwrap();
        let (proof,out)=original::verify(&p,&bytes(&c),&r).unwrap();
        assert_eq!(hash(&out),fixture["stdout_sha256"]);
        assert_eq!(proof.create_sha256,fixture["create_sha256"]);
        assert_eq!(proof.stderr_sha256,fixture["stderr_sha256"]);
        assert_eq!(proof.challenge_sha256,fixture["challenge"]);
        assert_eq!(proof.status,1);assert_eq!(proof.exitcode,0);
    }
    #[test] fn swapped_task_mutated_create_and_ambiguous_logs_cannot_enable_gpu(){
        let (_,p,r,c)=load();
        for (k,n) in [("workspace","response"),("create","request"),("create","response"),("task","request"),
                       ("info","response"),("stdout","request"),("stdout","response"),("stderr","response")]{
            let mut changed=c.clone();changed["frames"][k][n]=json!("CgNmb28=");
            assert!(original::verify(&p,&bytes(&changed),&r).is_err(),"{k} {n}");
        }
        let mut copy=c.clone();
        copy["deadline_unix"]=json!(c["deadline_unix"].as_u64().unwrap()+1);
        assert!(original::verify(&p,&bytes(&copy),&r).is_err());
        let mut other=r.clone();other.head="0".repeat(64);
        assert!(original::verify(&p,&bytes(&c),&other).is_err());
    }
}


pub(crate) fn verify_failed_cpu(p:&Profile,capture:&[u8],consumption:&Receipt)
    ->Result<lab_core::olmo_path_operation::FailedCpu,LabError>{
    original::verify_failed(p,capture,consumption)
}

include!("olmo_tranche_store.inc");
