//! Version3 target activation is not a resource reservation or dispatch grant.
use super::*;
fn governed(k:&str)->bool { matches!(k,"execution.scope_admit"|"execution.submit"|"attempt.claim"|"attempt.consume_start"|"execution.recover") }
fn check(k:&str,version:u32,profile:&str,selected:bool)->Result<(),LabError>{
 if governed(k)&&matches!((version,profile),(3,STAGED_TINY_PROFILE)|(4,COMPOSITE_PROFILE))&&!selected {return Err(conflict("staged Tiny activation requires its currently selected resource policy before new work"));}Ok(())
}
pub(crate) fn require_staged_admission(c:&Envelope,r:&impl StateReader,selected:bool,evidence:&crate::execution::Evidence)->Result<(),LabError>{
 if !governed(&c.command_type){return Ok(())}
 if let Some((_,active))=require_active(r)? {
 if let [cap @ Capability::CatechismCalibration { .. }] = active.document.capabilities.as_slice() {
     if r.calibration_funding().is_none_or(|basis| !basis.names(c)) {
         return Err(conflict("calibration requires its verified financial selection"));
     }
     return calibration_command(c, cap);
 }
 if active.document.schema_version==4&&active.document.profile==COMPOSITE_PROFILE&&provider_only(c,r,evidence)? {return Ok(());}
 check(&c.command_type,active.document.schema_version,&active.document.profile,selected)?;}Ok(())
}

// A signed capability names one logical attempt even when ordinary CPU
// capacity later becomes available. Recovery and deliberate replication would
// each introduce another attempt and need a new authorization.
fn calibration_command(c: &Envelope, cap: &Capability) -> Result<(), LabError> {
    use crate::execution::{request, Command};
    let Capability::CatechismCalibration { scope_id, execution_id, attempt_id, worker_id, .. } = cap
        else { return Err(invalid("missing calibration capability")); };
    let authorized = match request(c)? {
        Command::ScopeAdmit(p) => &p.scope_id == scope_id && p.import_policy_selection.is_none()
            && p.sandbox_enrollment_sha256.is_none() && p.local_tiny_policy_sha256.is_none(),
        Command::Submit(p) => &p.scope_id == scope_id && &p.execution_id == execution_id
            && &p.attempt_id == attempt_id && p.replication_of.is_none(),
        Command::Claim(p) | Command::ConsumeStart(p) => &p.attempt_id == attempt_id
            && &p.worker_id == worker_id,
        Command::Recover(_) => false,
        _ => return Err(invalid("unexpected calibration admission command")),
    };
    if !authorized { return Err(conflict("command exceeds the single enrolled calibration attempt")); }
    Ok(())
}
// Selection is from the typed scope evidence or already retained execution,
// never merely from the presence of a provider capability in the activation.
fn provider_only(c:&Envelope,r:&impl StateReader,evidence:&crate::execution::Evidence)->Result<bool,LabError>{
 use crate::execution as ex;
 let investigator=ex::ResourceClass::Investigator;
 Ok(match ex::request(c)? {
  ex::Command::ScopeAdmit(_) => match evidence {
   ex::Evidence::Scope{document,..}|ex::Evidence::OperationalScope{document,..}=>!document.entries.is_empty()&&document.entries.iter().all(|e|e.resource_class==investigator),
   _=>false,
  },
  ex::Command::Submit(p)=>{let(_,scope)=ex::scope(r,&p.scope_id)?;p.resource_class==investigator&&!scope.document.entries.is_empty()&&scope.document.entries.iter().all(|e|e.resource_class==investigator)},
  ex::Command::Claim(p)|ex::Command::ConsumeStart(p)=>{let(_,a)=ex::attempt(r,&p.attempt_id)?;ex::execution(r,&a.execution_id)?.1.resource_class==investigator},
  ex::Command::Recover(p)=>ex::execution(r,&p.execution_id)?.1.resource_class==investigator,
  _=>false,
 })
}
#[cfg(test)] mod tests {
 use super::*;
 #[test]
 fn calibration_names_exactly_one_scope_execution_attempt_and_worker() {
     let cap = Capability::CatechismCalibration {
         capability_id: CALIBRATION_CAPABILITY.into(), target_enrollment_sha256: "7".repeat(64),
         scope_id: "s".into(), execution_id: "e".into(), attempt_id: "a".into(), worker_id: "w".into(),
         specification_sha256: "1".repeat(64), instrument_sha256: "2".repeat(64), request_sha256: "3".repeat(64),
     };
     let check = |kind, payload| {
         let cmd: Envelope = serde_json::from_value(json!({"schema_version":2, "command_id":"generated",
             "type":kind, "preconditions":{}, "payload":payload})).unwrap();
         calibration_command(&cmd, &cap).is_ok()
     };
     let submit = json!({"scope_id":"s", "execution_id":"e", "attempt_id":"a", "reservation_nano_usd":2290000000_i64,
         "specification_sha256":"1".repeat(64), "instrument_sha256":"2".repeat(64),
         "request_sha256":"3".repeat(64), "resource_class":"cpu", "replication_of":null});
     assert!(check("execution.submit", submit.clone()));
     for field in ["scope_id", "execution_id", "attempt_id", "replication_of"] {
         let mut other = submit.clone(); other[field] = json!("other");
         assert!(!check("execution.submit", other));
     }
     for kind in ["attempt.claim", "attempt.consume_start"] {
         assert!(check(kind, json!({"attempt_id":"a","worker_id":"w"})));
         assert!(!check(kind, json!({"attempt_id":"b","worker_id":"w"})));
         assert!(!check(kind, json!({"attempt_id":"a","worker_id":"other"})));
     }
     assert!(!check("execution.recover", json!({"execution_id":"e","attempt_id":"b",
         "additional_reservation_nano_usd":2290000000_i64,"reason":"try again"})));
 }
 #[test] fn all_new_work_boundaries_refuse_activation_only(){for k in ["execution.scope_admit","execution.submit","attempt.claim","attempt.consume_start","execution.recover"]{assert!(check(k,3,STAGED_TINY_PROFILE,false).is_err(),"{k}");assert!(check(k,3,STAGED_TINY_PROFILE,true).is_ok());}}
 #[test] fn collection_and_legacy_semantics_unchanged(){for k in ["attempt.collect_local","execution.settle_local","observation.cost","authority.imported_observe"]{assert!(check(k,3,STAGED_TINY_PROFILE,false).is_ok());}assert!(check("attempt.consume_start",2,PAIRED_TINY_PROFILE,false).is_ok());assert!(check("execution.submit",1,PROFILE,false).is_ok());}

 #[test] fn composite_provider_selection_does_not_exempt_cpu_or_mixed_scope(){
  use crate::execution as ex;
  struct Empty;impl StateReader for Empty{fn entity(&self,_:&str)->Result<Option<Entity>,LabError>{Ok(None)}}
  let h="a".repeat(64);
  let c:Envelope=serde_json::from_value(json!({"schema_version":2,"command_id":"scope","type":"execution.scope_admit","preconditions":{},"payload":{"scope_id":"s","investigation_id":"i","scope_sha256":h}})).unwrap();
  let entry=ex::ScopeEntry{specification_sha256:h.clone(),instrument_sha256:h.clone(),request_sha256:h.clone(),resource_class:ex::ResourceClass::Investigator,maximum_reservation_nano_usd:lab_accounting::Money::ZERO,grant_ids:vec![],source_model_id:None,remote_tiny_transport:None};
  let mut doc=ex::ScopeDocument{schema_version:1,investigation_id:"i".into(),plan_sha256:h.clone(),budget_id:"b".into(),entries:vec![entry]};
  let evidence=|d:ex::ScopeDocument|ex::Evidence::OperationalScope{scope_sha256:h.clone(),document:d,effects:BTreeMap::new()};
  assert!(provider_only(&c,&Empty,&evidence(doc.clone())).unwrap());
  doc.entries[0].resource_class=ex::ResourceClass::Cpu;
  assert!(!provider_only(&c,&Empty,&evidence(doc.clone())).unwrap());
  let mut provider=doc.entries[0].clone();provider.resource_class=ex::ResourceClass::Investigator;doc.entries.push(provider);
  assert!(!provider_only(&c,&Empty,&evidence(doc.clone())).unwrap());
  doc.entries.clear();assert!(!provider_only(&c,&Empty,&evidence(doc)).unwrap());
  assert!(check("execution.scope_admit",4,COMPOSITE_PROFILE,false).is_err());
  assert!(check("attempt.consume_start",4,COMPOSITE_PROFILE,false).is_err());
 }
}
