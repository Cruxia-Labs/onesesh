//! The selected tranche changes one native budget row after the completed CPU check.
use crate::{conflict, execution, olmo, olmo_path_operation, reserved_paid, Entity, Envelope, LabError};
use serde::{Deserialize, Serialize};
use serde_json::{json,Value};
use std::collections::BTreeMap;

pub const CPU_HEAD:&str="5aa4cc111e2fd5e09294bec719a1ebb24ab6a6fdf47a9c752c5e8b3eb9f273d2";
pub const CPU_RECEIPT:&str="c1d9aac5cd58bc65926a1d99b7856d53c17289e4da376e7addf6d796b72a40b6";
pub const GENERATION:&str="rust-paused-authority-2881";
pub const ORIGINAL_APPROVAL:&str="36431669fbc952b2499d28e12600c786cafb7d0cad07bbc0e41951239e0eef99";
pub const OLD:i64=600_000_000_000;
pub const NEW:i64=725_000_000_000;
pub const CEILING:i64=2_000_000_000_000;
pub const GPU:i64=15_552_000_000;
const RESERVED:i64=544_892_360_000;
const SPENT:i64=1_284_868_574;
const CAMPAIGN:&str="a70f52e29dea7ca45fa7a0ac3436346f55d9adb58199ff935964d19efb52d99f";
pub fn ensure(ok:bool, reason:&'static str)->Result<(),LabError>{
    if ok {Ok(())} else {Err(conflict(reason))}
}

#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tranche {
    pub schema:String,
    pub owner_decision_sha256:String,
    pub observation_sha256:String,
    pub review_sha256:String,
    pub budget_version:u64,
    pub budget_data_sha256:String,
    pub administrative_holds_nano_usd:i64,
}
pub fn enrolled()->Result<Tranche,LabError>{
    let p:Option<Tranche>=serde_json::from_slice(include_bytes!("olmo_tranche.json"))
        .map_err(|_|crate::corrupt("Malformed compiled tranche enrollment"))?;
    let p=p.ok_or_else(||conflict("No approved tranche was enrolled"))?;
    p.validate()?;
    Ok(p)
}
pub fn approval()->Value{
    json!({"schema_version":1,"budget_id":"legacy","ceiling_nano_usd":CEILING,"released_nano_usd":NEW})
}

impl Tranche{
    pub fn validate(&self)->Result<(),LabError>{
        for h in [&self.owner_decision_sha256,&self.observation_sha256,&self.review_sha256,&self.budget_data_sha256]{
            crate::validate_digest(h)?;
        }
        ensure(self.schema=="olmo-paused-tranche/1" && self.budget_version>0 && self.budget_version<u64::MAX
            && self.administrative_holds_nano_usd>=143_980_000_000, "Tranche observation or administrative allowance differs")
    }
    pub fn command(&self)->Result<Envelope,LabError>{
        self.validate()?;
        Ok(Envelope{schema_version:2,command_id:format!("olmo-release-{}",self.owner_decision_sha256),
            command_type:"authority.release".into(),expected_head:Some(CPU_HEAD.into()),
            preconditions:BTreeMap::from([("lab:control".into(),288),("budget:legacy".into(),self.budget_version)]),
            payload:json!({"budget_id":"legacy","approval_sha256":reserved_paid::digest(&approval())?})})
    }
    pub fn check_cut(&self,generation:&str,sequence:u64,head:&str,paused:bool)->Result<(),LabError>{
        ensure(generation==GENERATION && sequence==1483 && head==CPU_HEAD && paused,
               "Tranche requires the original paused CPU cut")
    }
    pub fn verify_budget(&self, entity:&Entity, after:bool)->Result<(),LabError>{
        let expected=self.budget_version.checked_add(u64::from(after)).ok_or_else(||conflict("Budget version overflow"))?;
        ensure(entity.key=="budget:legacy" && entity.kind=="budget" && entity.version==expected,"Wrong tranche budget version")?;
        let b:execution::BudgetData=serde_json::from_value(entity.data.clone()).map_err(|_|crate::corrupt("Malformed tranche budget"))?;
        let expected_approval=if after{reserved_paid::digest(&approval())?}else{ORIGINAL_APPROVAL.into()};
        ensure(b.budget_id=="legacy" && b.approval_sha256==expected_approval && b.authority.ceiling().get()==CEILING
            && b.authority.released().get()==if after{NEW}else{OLD}
            && b.totals.reserved_nano_usd.get()==i128::from(RESERVED) && b.totals.spent_nano_usd.get()==i128::from(SPENT),
            "Native budget or previous liabilities differ from the observed cut")?;
        let mut original=entity.data.clone();
        if after {
            original["authority"]["released_nano_usd"]=json!(OLD);
            original["approval_sha256"]=json!(ORIGINAL_APPROVAL);
        }
        ensure(reserved_paid::digest(&original)?==self.budget_data_sha256,"Tranche would change the observed budget lineage or totals")?;
        self.headroom(i128::from(NEW-RESERVED-SPENT),i128::from(GPU))
    }
    pub fn headroom(&self,available:i128,remaining:i128)->Result<(),LabError>{
        ensure((0..=i128::from(GPU)).contains(&remaining)
            && available.checked_sub(i128::from(self.administrative_holds_nano_usd)).is_some_and(|free|free>=remaining),
            "Insufficient released funds after protecting administrative commitments")
    }
    pub fn outcome(&self)->Value{
        json!({"budget_id":"legacy","version":self.budget_version+1,"dispatch_authorized":false})
    }
}
// Old enrolled work can still be replayed through its original approval. The successor
// must select the exact V4 plan and campaign and retain its original allocation reference.
pub fn funded_scope(plan:&crate::olmo_recovery::Plan,c:&olmo::Campaign,b:&execution::BudgetData,setup_approval:&str)
    ->Result<Option<Tranche>,LabError>{
    if setup_approval==b.approval_sha256{return Ok(None);}
    let p=enrolled()?;
    ensure(setup_approval==ORIGINAL_APPROVAL && b.approval_sha256==reserved_paid::digest(&approval())?
        && b.authority.released().get()==NEW && b.authority.ceiling().get()==CEILING && b.budget_id=="legacy"
        && reserved_paid::digest(plan)?==olmo_path_operation::FOURTH_PLAN && reserved_paid::digest(c)?==CAMPAIGN,
        "Tranche does not authorize these scientific enrollments")?;
    Ok(Some(p))
}
#[cfg(test)]
#[path="olmo_tranche_tests.rs"]
mod tests;
