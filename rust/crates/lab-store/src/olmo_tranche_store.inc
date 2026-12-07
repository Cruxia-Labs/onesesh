use lab_core::olmo_tranche as tranche;

fn verify_budget_event(p:&tranche::Tranche,event:&crate::Event)->Result<(),LabError>{
    expect(event.schema_version==crate::SCHEMA_VERSION,"Unexpected native event schema")?;
    p.check_cut(&event.generation,event.sequence.checked_sub(1).ok_or_else(||fail("Invalid tranche sequence"))?,&event.previous_head,true)?;
    expect(event.handoff_origin_sha256.is_none() && event.activation_origin_sha256.is_none() &&
        event.exposure_origin_sha256.is_none() && event.exposure_checked_at_unix_seconds.is_none() &&
        event.olmo_gpu_funding_opening.is_none() && event.administrative_control_origin_sha256.is_none() &&
        event.administrative_registry_origin_sha256.is_none(),"Tranche carries unexpected capability evidence")?;
    let c=p.command()?;
    expect(event.command==c && event.request_hash==lab_core::request_hash(&c)? && event.outcome==p.outcome()
        && event.writes.len()==1,"Tranche event must contain only the enrolled release")?;
    p.verify_budget(&event.writes[0],true)
}

pub(crate) fn verify_tranche_receipt(db:&rusqlite::Connection,p:&tranche::Tranche)->Result<Receipt,LabError>{
    let c=p.command()?;
    let receipt=read_receipt(db,&c.command_id)?.ok_or_else(||fail("Missing tranche receipt"))?;
    let (raw,head):(String,String)=db.query_row("SELECT event_json,head FROM events WHERE sequence=1484",[],
        |row|Ok((row.get(0)?,row.get(1)?))).map_err(storage)?;
    let event:crate::Event=serde_json::from_str(&raw).map_err(storage)?;
    verify_budget_event(p,&event)?;
    expect(crate::event_hash(raw.as_bytes())==head && head==receipt.head && receipt.sequence==1484
        && receipt.request_hash==event.request_hash && receipt.outcome==event.outcome,"Tranche receipt or event ancestry changed")?;
    Ok(receipt)
}

impl Store {
    // The private phase has a single store mutex and exclusive writer ownership.
    #[cfg(target_os="linux")]
    pub fn olmo_tranche_status(&self,m:&Management)->Result<Value,LabError>{
        let p=tranche::enrolled()?;
        let cmd=p.command()?;
        let info=self.info()?;
        expect(m.funding_enabled && m.id()?==lab_core::olmo_path_operation::FOURTH_PROFILE && self.is_olmo_campaign_disk_clone()
            && info.generation==tranche::GENERATION,"Different paused OLMo management")?;
        let receipt=if read_receipt(&self.connection,&cmd.command_id)?.is_some(){Some(verify_tranche_receipt(&self.connection,&p)?)}else{None};
        let (be,b)=lab_core::execution::budget(&SqlReader(&self.connection),"legacy")?;
        let totals=lab_accounting::indexed_budget_totals(&b.authority,&b.totals).map_err(storage)?;
        let exact=|n:i128|i64::try_from(n).map_err(storage);
        Ok(json!({"command":cmd,"receipt":receipt,"owner_decision_sha256":p.owner_decision_sha256,
            "administrative_holds_nano_usd":p.administrative_holds_nano_usd,"old_released_nano_usd":tranche::OLD,
            "new_released_nano_usd":tranche::NEW,"observation_sha256":p.observation_sha256,"review_sha256":p.review_sha256,
            "budget":{"version":be.version,"approval_sha256":b.approval_sha256,"released_nano_usd":totals.released_nano_usd.get(),
            "nominal_reservation_nano_usd":exact(totals.nominal_reservation_nano_usd.get())?,
            "reserved_nano_usd":exact(totals.reserved_nano_usd.get())?,"spent_nano_usd":exact(totals.spent_nano_usd.get())?,
            "available_nano_usd":exact(totals.available_nano_usd.get())?}}))
    }

    #[cfg(target_os="linux")]
    pub fn release_olmo_tranche(&mut self,m:&Management,c:&Envelope)->Result<Value,LabError>{
        let p=tranche::enrolled()?;
        expect(m.funding_enabled && self.is_olmo_campaign_disk_clone() && m.id()?==lab_core::olmo_path_operation::FOURTH_PROFILE
            && *c==p.command()?,"Command differs from the enrolled finance decision")?;
        if read_receipt(&self.connection,&c.command_id)?.is_some(){
            return Ok(json!({"receipt":verify_tranche_receipt(&self.connection,&p)?,"fresh_handoff":null}));
        }
        let info=self.info()?;
        let paused=self.entity("lab:control")?.is_some_and(|e|e.version==288 && e.data==json!({"paused":true}));
        p.check_cut(&info.generation,info.sequence,&info.head,paused)?;
        let ready=self.receipt(&m.action_id(Step::AcceptCpu)?)?.ok_or_else(||fail("Missing original CPU result"))?;
        expect(ready.sequence==1483 && ready.head==info.head && pin(&serde_json::to_value(&ready).map_err(storage)?)?==tranche::CPU_RECEIPT,
            "Funding requires the original CPU result")?;
        let (be,_)=lab_core::execution::budget(&SqlReader(&self.connection),"legacy")?;
        p.verify_budget(&be,false)?;
        let raw=lab_core::canonical_record_bytes(&tranche::approval())?;
        let held=self.artifacts.put(&raw).map_err(storage)?;
        expect(held.sha256==c.payload["approval_sha256"],"Incorrect retained approval document")?;
        let snap=match self.execution_admission(c)?{
            crate::execution::ExecutionAdmission::Pending(snapshot)=>snapshot,
            crate::execution::ExecutionAdmission::Retained(_)=>return Err(fail("Unexpected concurrent tranche commit")),
        };
        let committed=self.execute_execution(snap.verify()?)?;
        expect(verify_tranche_receipt(&self.connection,&p)?==committed,"Release receipt readback differs")?;
        Ok(json!({"receipt":committed,"fresh_handoff":null}))
    }
}
pub(crate) fn check_tranche_event(event:&crate::Event)->Result<(),LabError>{
    verify_budget_event(&tranche::enrolled()?,event)
}

#[cfg(test)]
mod olmo_tranche_store_tests {
    use super::*;
    use lab_core::olmo_tranche::{self as f,Tranche};
    use rusqlite::params;

    fn specimen()->(Tranche,crate::Event) {
        let mut data=json!({"budget_id":"legacy","approval_sha256":f::ORIGINAL_APPROVAL,
            "authority":{"ceiling_nano_usd":f::CEILING,"released_nano_usd":f::OLD},
            "totals":{"nominal_reservation_nano_usd":"544892360000","reserved_nano_usd":"544892360000","spent_nano_usd":"1284868574"}});
        let p=Tranche{schema:"olmo-paused-tranche/1".into(),owner_decision_sha256:"a".repeat(64),
            observation_sha256:"b".repeat(64),review_sha256:"c".repeat(64),budget_version:11,
            budget_data_sha256:pin(&data).unwrap(),administrative_holds_nano_usd:143_980_000_000};
        let c=p.command().unwrap();data["approval_sha256"]=c.payload["approval_sha256"].clone();
        data["authority"]["released_nano_usd"]=json!(f::NEW);
        let event=serde_json::from_value(json!({"schema_version":22,"generation":f::GENERATION,"sequence":1484,
            "previous_head":f::CPU_HEAD,"request_hash":lab_core::request_hash(&c).unwrap(),"command":c,
            "writes":[{"key":"budget:legacy","kind":"budget","version":12,"data":data}],"outcome":p.outcome()})).unwrap();
        (p,event)
    }

    #[test]
    fn receipt_is_recoverable_without_mutation_and_substituted_command_or_extra_write_is_refused() {
        let (p,mut e)=specimen();
        let raw=String::from_utf8(lab_core::canonical_record_bytes(&serde_json::to_value(&e).unwrap()).unwrap()).unwrap();
        let db=rusqlite::Connection::open_in_memory().unwrap();
        let head=crate::event_hash(raw.as_bytes());
        db.execute_batch("CREATE TABLE events (sequence INTEGER PRIMARY KEY,event_json TEXT,head TEXT);
            CREATE TABLE command_receipts(command_id TEXT PRIMARY KEY,request_hash TEXT,sequence INTEGER,head TEXT,outcome_json TEXT);").unwrap();
        db.execute("INSERT INTO events VALUES (1484,?1,?2)",params![raw,head]).unwrap();
        db.execute("INSERT INTO command_receipts VALUES(?1,?2,1484,?3,?4)",
            params![e.command.command_id,e.request_hash,head,crate::encoded(&e.outcome).unwrap()]).unwrap();
        db.execute_batch("PRAGMA query_only=ON").unwrap();
        let receipt=verify_tranche_receipt(&db,&p).unwrap();
        assert_eq!(receipt,verify_tranche_receipt(&db,&p).unwrap());
        assert_eq!(receipt.sequence,1484);
        let mut other=p.clone();other.owner_decision_sha256="d".repeat(64);
        assert!(verify_tranche_receipt(&db,&other).is_err());
        e.writes.push(e.writes[0].clone());
        assert!(verify_budget_event(&p,&e).is_err());
        e.writes.pop();e.previous_head="0".repeat(64);
        assert!(verify_budget_event(&p,&e).is_err());
    }
}
