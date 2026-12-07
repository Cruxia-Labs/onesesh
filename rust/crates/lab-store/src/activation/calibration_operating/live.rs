use super::*;
use crate::{calibration_controller::Enrollment as Inputs, replacement_storage::cloud_fence as cloud,
    root_observation, systemd_identity::Cancellation};
use std::sync::{Arc,Mutex};

#[derive(Clone)]
pub(crate) struct Authority {
    inputs: Inputs,
    pending: Arc<Mutex<Option<cloud::Pending>>>,
}
impl std::fmt::Debug for Authority {
    fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result { f.write_str("CalibrationAuthority") }
}
impl Authority {
    pub(crate) fn new(inputs:Inputs,p:&Preparation)->Result<Self,LabError>{
        need(inputs.ticket_sha256==p.ticket.digest()? && inputs.prior_activation_id==p.prior_activation_id
            && target_sha256(&inputs.target)?==p.activation.capabilities[0].target(),
            "different private admission target")?;
        Ok(Self{inputs,pending:Arc::new(Mutex::new(None))})
    }
    fn context(&self,s:&Store,c:&Envelope,w:&wire::Window)->Result<(Preparation,core::ActivationData),LabError>{
        let scope=s.calibration_scope().ok_or_else(||invalid("unselected source"))?;
        scope.check_preparation_command(c)?;
        let p=scope.preparation().ok_or_else(||invalid("missing prepared controls"))?.clone();
        need(self.inputs.ticket_sha256==p.ticket.digest()? && c.expected_head.as_ref()==Some(&s.info()?.head)
            && matches!(c.command_type.as_str(),"authority.handoff_revoke"|"authority.handoff_activate"),
            "stale or unrelated operational request")?;
        let old=predecessor(&SqlReader(&s.connection),&p.prior_activation_id,&p.activation.handoff_id,c)?;
        replacement::check_unused(&SqlReader(&s.connection),&old,&p,&self.inputs.target,&s.private_artifacts,&s.private_archives)?;
        let prior=prior_window(&s.private_artifacts,&s.private_archives,&old)?;
        compatible(&old,&p,&self.inputs.target,&source_records_sha256(&s.activation_source_records()?)?)?;
        check_window(w,&prior,&old,&p)?;
        w.check_physical(s)?;
        Ok((p,old))
    }
    pub(crate) fn request(&self,s:&Store,c:&Envelope)->Result<Value,LabError>{
        let mut slot=self.pending.lock().map_err(storage)?;
        if let Some(p)=slot.as_ref(){
            p.still_current(c)?;
            return Ok(json!({"command_id":c.command_id,"state":"observation_requested","nonce":p.challenge().nonce()}));
        }
        let p=cloud::Pending::begin_for(s,c,&self.inputs.source_window,wire::Purpose::Calibration,
            |w|self.context(s,c,w).map(|_|()))?;
        p.still_current(c)?;
        cloud::persist_challenge(p.challenge())?;
        let out=json!({"command_id":c.command_id,"state":"observation_requested","nonce":p.challenge().nonce()});
        *slot=Some(p);Ok(out)
    }
    pub(crate) fn verify(&self,s:&Store,c:&Envelope)->Result<VerifiedActivationCommand,LabError>{
        let mut slot=self.pending.lock().map_err(storage)?;
        let pending=slot.as_ref().ok_or_else(||invalid("first request the selected source observation"))?;
        let proof=pending.finish_for(c,wire::Purpose::Calibration,|w|self.context(s,c,w).map(|_|()))?;
        let window=proof.selected_window()?;
        let (p,old)=self.context(s,c,&window)?;
        let (wire_raw,_)=root_observation::protected_config(&self.inputs.provider_wire.path,256*1024)?;
        need(hash(&wire_raw)==self.inputs.provider_wire.sha256,"different original provider request")?;
        let peer=calibration_target::CalibrationPeer::inspect_preparation(s,&p.ticket,&self.inputs.target,&wire_raw,&p.policy,&Cancellation::new())?;
        let mut refs=BTreeMap::new();
        let mut put=|k:&str,b:&[u8]|->Result<(),LabError> {
            let r=s.private_archives.put(b).map_err(storage)?;
            refs.insert(k.to_owned(),core::PrivateRef{sha256:r.sha256,size_bytes:r.bytes});Ok(())
        };
        let (w,h,o)=proof.originals();
        for (name,data) in [("window",w),("challenge",h),("observation",o),("wire",&wire_raw)] {put(name,data)?;}
        put("service",&peer.service_original()?)?;
        put("sender_selection",&peer.sender_selection_original()?)?;
        let records=s.calibration_scope().ok_or_else(||invalid("missing private scope"))?.proof_inputs()?;
        for (name,bytes) in ["episode","plan","scope","grants"].iter().zip(&records){put(name,bytes)?;}
        let ticket_bytes=lab_core::canonical_bytes(&json!({"schema":"supervised-cpu-calibration-ticket/1","ticket":p.ticket}))?;
        let ticket_pin=p.ticket.digest()?;
        need(hash(&ticket_bytes)==ticket_pin,"selected ticket has a different identity")?;
        put("calibration_ticket",&ticket_bytes)?;
        need(s.private_archives.read(&ticket_pin).map_err(storage)?==ticket_bytes,
            "retained standalone calibration ticket differs")?;
        put("preparation",&record(&p)?)?;
        put("target_enrollment",&record(&self.inputs.target)?)?;
        for (name,digest) in [("specification",&p.ticket.specification_sha256),("instrument",&p.ticket.instrument_sha256),("request",&p.ticket.request_sha256)] {
            put(name,&s.artifacts.read(digest).map_err(storage)?)?;
        }
        let evidence=match core::request(c)? {
            core::Command::Activate(v)=>{
                need(v.activation_sha256==core::document_id(&p.activation)?,"different next activation")?;
                core::Evidence::Activate{document:p.activation.clone(),fence:old.fence,origin_sha256:String::new(),private_objects:vec![]}
            }
            core::Command::Revoke(v)=>{
                let reason=reason_bytes(&p)?;
                need(hash(&reason)==v.reason_sha256,"different private revocation reason")?;
                put("reason",&reason)?;
                core::Evidence::Revoke{reason_sha256:v.reason_sha256,size_bytes:reason.len() as u64,origin_sha256:String::new(),private_objects:vec![]}
            }
            _=>return Err(invalid("unselected control")),
        };
        let origin=Origin{schema_version:1,profile:PROFILE.into(),command:c.clone(),generation:p.activation.target_generation.clone(),
            opening_sha256:p.activation.handoff_id.clone(),source_records_sha256:p.activation.obligation_mapping_sha256.clone(),references:refs,evidence};
        let raw=record(&origin)?;
        let blob=s.private_artifacts.put(&raw).map_err(storage)?;
        replay(&origin,&SqlReader(&s.connection),&s.private_artifacts,&s.private_archives)?;
        peer.check()?;
        proof.check(c)?;
        *slot=None;
        Ok(VerifiedActivationCommand{command:c.clone(),generation:origin.generation.clone(),private_root:s.private_artifacts.root().into(),
            archive_root:s.private_archives.root().into(),committed:CommitEvidence{evidence:final_evidence(&origin,&blob.sha256,blob.bytes)?,
            origin_sha256:blob.sha256},current_access:None,replacement_access:Some(proof)})
    }
}
