//! Reconstruct the original one-shot SDK exchange independently of the sender's interpretation.
use super::*;
use serde::Deserialize;
use base64::{engine::general_purpose::STANDARD,Engine};
use crate::sandbox::{proto_bytes,varint,stdout::{field,Field}};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pair{request:String,response:String}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Original{schema:String,start_unix:u64,deadline_unix:u64,profile_sha256:String,consumed_head:String,frames:BTreeMap<String,Pair>}

fn req1(n:u64,s:&str)->Vec<u8>{let mut b=Vec::new();proto_bytes(&mut b,n,s.as_bytes());b}
fn integer(out:&mut Vec<u8>,n:u64,v:u64){varint(out,n<<3);varint(out,v);}
fn nested<'a>(mut raw:&'a[u8],wanted:u64)->Result<Vec<&'a[u8]>,LabError>{
    let mut out=vec![];
    while !raw.is_empty(){let (n,v)=field(&mut raw)?;if n==wanted{
        if let Field::Bytes(b)=v {out.push(b)}else{return Err(fail("Expected message or byte field"));}
    }}
    Ok(out)
}

fn word(raw:&[u8],n:u64)->Result<&[u8],LabError>{
    let found=nested(raw,n)?;
    match found.as_slice(){[v]=>Ok(v),_=>Err(fail("Missing or ambiguous provider field"))}
}

fn named(raw:&[u8],n:u64,prefix:&str)->Result<String,LabError>{
    let text=std::str::from_utf8(word(raw,n)?).map_err(|_|fail("Malformed provider identity"))?;
    expect(text.strip_prefix(prefix).is_some_and(|s| !s.is_empty() && s.len()<=96 &&
           s.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'-'|b'_'))),"Wrong provider identity")?;
    Ok(text.into())
}

fn number(mut buf:&[u8],id:u64)->Result<Option<u64>,LabError>{
    let mut val=None;
    while !buf.is_empty(){let (n,v)=field(&mut buf)?;if n==id{
        let Field::Int(v)=v else{return Err(fail("Wrong wire number"))};
        expect(val.replace(v).is_none(),"Ambiguous wire number")?;
    }}
    Ok(val)
}

fn float64(mut buf:&[u8],id:u64)->Result<Option<f64>,LabError>{
    let mut val=None;
    while !buf.is_empty(){let before=buf;let (n,v)=field(&mut buf)?;if n==id{
        let used=before.len()-buf.len();
        expect(matches!(v,Field::Fixed) && before[0]&7==1 && used>=9,"Expected a fixed64 timestamp")?;
        let stamp=f64::from_le_bytes(before[used-8..used].try_into().map_err(|_|fail("Malformed timestamp"))?);
        expect(stamp.is_finite() && stamp>0.0 && val.replace(stamp).is_none(),"Invalid or repeated timestamp")?;
    }}
    Ok(val)
}

fn archive_req(app:&str,task:&str,fd:u64,lo:u64,hi:u64)->Vec<u8>{
    let mut q=req1(1,app);
    for (n,t) in [(2,lo),(3,hi)]{let mut time=vec![];integer(&mut time,1,t);proto_bytes(&mut q,n,&time);}
    integer(&mut q,4,64);integer(&mut q,5,fd);proto_bytes(&mut q,8,task.as_bytes());q
}

impl Original{
    fn reply(&self,label:&str,expected:&[u8])->Result<Vec<u8>,LabError>{
        let p=self.frames.get(label).ok_or_else(||fail("Missing private CPU frame"))?;
        let req=STANDARD.decode(&p.request).map_err(|_|fail("Malformed original CPU request"))?;
        let resp=STANDARD.decode(&p.response).map_err(|_|fail("Malformed original CPU response"))?;
        expect(req==expected && resp.len()<=256*1024,"Original provider request differs")?;
        Ok(resp)
    }
    fn logs(&self,label:&str,fd:u64,app:&str,task:&str,lo:u64,hi:u64)->Result<Vec<u8>,LabError>{
        let resp=self.reply(label,&archive_req(app,task,fd,lo,hi))?;
        let batches=nested(&resp,1)?;
        expect(batches.len()<64,"Saturated provider log page")?;
        let mut raw=vec![];let mut count=0;let mut previous=0;
        for b in batches{
            for named in nested(b,1)?{expect(named.is_empty()||named==task.as_bytes(),"Foreign log task")?;}
            for row in nested(b,2)?{
                count+=1;
                expect(count<64 && number(row,8)?==Some(fd),"Saturated or foreign log stream")?;
                for named in nested(row,13)?{expect(named.is_empty()||named==task.as_bytes(),"Foreign log container")?;}
                for named in nested(row,14)?{expect(named.is_empty()||named==b"main","Foreign log container name")?;}
                let stamp=match number(row,12)? {Some(v) if v!=0=>v,_=>(float64(row,7)?.ok_or_else(||fail("Missing log timestamp"))?*1e9).round() as u64};
                expect(stamp>=previous && stamp/1_000_000_000>=lo && stamp<=hi*1_000_000_000,"Out-of-range or reordered log record")?;
                previous=stamp;
                let data=nested(row,1)?;
                expect(data.len()<=1,"Duplicated log record")?;
                if let Some(b)=data.first(){expect(raw.len()+b.len()<=65536,"Oversize CPU output")?;raw.extend_from_slice(b);}
            }
        }
        expect(count>0 && !raw.is_empty(),"Empty CPU log")?;Ok(raw)
    }
}

pub(super) fn verify(p:&Profile,capture:&[u8],consumption:&Receipt)->Result<(VerifiedCpu,Vec<u8>),LabError>{
    expect(capture.len()<=512*1024,"Oversize original CPU capture")?;
    let c:Original=serde_json::from_slice(capture).map_err(storage)?;
    let cpu=&p.plan.cpu;
    expect(c.schema=="olmo-path-cpu-original/1" && c.profile_sha256==p.id()? && c.consumed_head==consumption.head &&
           consumption.command_id==cpu.start && consumption.outcome["attempt"]==cpu.attempt &&
           c.frames.len()==6 && c.start_unix>=p.cpu_not_before && c.deadline_unix<=p.host_deadline &&
           c.start_unix.checked_add(u64::from(cpu.billable_seconds))==Some(c.deadline_unix),"Unowned CPU capture or time allowance")?;
    let d=&p.cpu_deployment;
    let effect=p.effect(&consumption.head)?;
    let wire=crate::sandbox::staged_transport::render(d,"preflight",&effect,&Value::Null,None)?;
    let acc=c.reply("workspace",&[])?;
    let token=std::str::from_utf8(word(&acc,1)?).map_err(storage)?;
    let token_ref=pin(&json!({"schema_version":1,"profile":"rust_modal_selected_client_v1","endpoint":"https://api.modal.com",
                              "client_type":"CLIENT_TYPE_CLIENT","token_id":token}))?;
    expect(!token.is_empty() && token_ref==p.client_reference_sha256 && word(&acc,2)?==cpu.workspace.as_bytes(),
           "Different enrolled Modal workspace or identity")?;
    let sb=named(&c.reply("create",&wire)?,1,"sb-")?;
    let task=named(&c.reply("task",&req1(1,&sb))?,1,"ta-")?;
    let info=c.reply("info",&req1(1,&task))?;
    let app=d["app_id"].as_str().ok_or_else(||fail("Missing enrolled app"))?;
    let facts=word(&info,2)?;
    expect(word(&info,1)?==app.as_bytes() && word(facts,1)?==task.as_bytes() && word(facts,7)?==sb.as_bytes(),
           "Original task does not belong to the selected start")?;
    let state=word(facts,4)?;
    expect(number(state,1)?==Some(1) && number(state,3)?.unwrap_or(0)==0,"CPU job did not succeed")?;
    let a=float64(facts,2)?.ok_or_else(||fail("Missing task start"))?;
    let b=float64(facts,3)?.ok_or_else(||fail("Missing task finish"))?;
    expect(a>=c.start_unix.saturating_sub(2) as f64 && a<=b && b<=(c.deadline_unix+2) as f64,"CPU task times differ")?;
    let lo=(c.start_unix-2).max(a.floor() as u64-1);let hi=(c.deadline_unix+2).min(b.ceil() as u64+1);
    let stdout=c.logs("stdout",1,app,&task,lo,hi)?;let stderr=c.logs("stderr",2,app,&task,lo,hi)?;
    let challenge=pin(&json!({"schema":"olmo-path-cpu-challenge/1","deployment_sha256":cpu.deployment_sha256,"effect":effect}))?;
    let stdout_sha256=hash(&stdout);
    let mut marker=lab_core::canonical_record_bytes(&json!({"schema":"olmo-path-cpu-output/1","challenge":challenge,
                                     "stdout_sha256":stdout_sha256,"stdout_size_bytes":stdout.len()}))?;
    marker.push(b'\n');
    expect(marker==stderr,"Incomplete or foreign challenge-bound CPU output")?;
    Ok((VerifiedCpu{attempt:cpu.attempt.clone(),execution:cpu.execution.clone(),consumed_start:cpu.start.clone(),
        sandbox_id:sb,task_id:task,request_sha256:cpu.request_sha256.clone(),deployment_sha256:cpu.deployment_sha256.clone(),
        transport_sha256:p.plan.transport_sha256.clone(),stdout_sha256,observation_sha256:hash(capture),workspace:cpu.workspace.clone(),
        asset_volume:cpu.asset_volume.clone(),scratch_volume:cpu.scratch_volume.clone(),publication_volume:cpu.publication_volume.clone(),
        image_sha256:cpu.image_sha256.clone(),create_sha256:hash(&wire),challenge_sha256:challenge,stderr_sha256:hash(&stderr),status:1,exitcode:0},stdout))
}


/// Read four original request/response pairs plus the two retained archive replies.
/// The SDK did not save its two AppFetchLogs requests on failure.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NegativeCapture {
    schema:String, profile_sha256:String, consumed_head:String,
    files:BTreeMap<String,String>,
}

#[derive(Deserialize)]
struct FailureAudit {
    attempt:String, frames:BTreeMap<String,FilePin>, issued:Option<Value>, terminal:Value,
}
#[derive(Deserialize)]
struct FilePin {sha256:String, bytes:usize}

pub(super) fn verify_failed(p:&Profile,capture:&[u8],consumption:&Receipt)->Result<lab_core::olmo_path_operation::FailedCpu,LabError>{
    const AUDIT:&[u8]=include_bytes!("olmo_failed_cpu_observer.json");
    expect(hash(AUDIT)=="2d4842bbe597342f8c1b6180599dcf5976352e923d77b61a6abe542badde2797",
           "Changed original scoped sender audit")?;
    verify_failure_evidence(p,capture,consumption,AUDIT)
}

fn verify_failure_evidence(p:&Profile,raw:&[u8],receipt:&Receipt,audit_raw:&[u8])->Result<lab_core::olmo_path_operation::FailedCpu,LabError>{
    use lab_core::olmo_path_operation::FailedCpu;
    expect(raw.len()<=512*1024,"Large failed CPU capture")?;
    let c:NegativeCapture=serde_json::from_slice(raw).map_err(storage)?;
    let audit:FailureAudit=serde_json::from_slice(audit_raw).map_err(storage)?;
    let spec=&p.plan.cpu;
    expect(c.schema=="olmo-path-cpu-failure-original/1" && c.profile_sha256==p.id()? && c.consumed_head==receipt.head &&
        audit.attempt==spec.attempt && receipt.command_id==spec.start && receipt.outcome["attempt"]==spec.attempt &&
        c.files.len()==14 && c.files.keys().eq(audit.frames.keys()),"Wrong CPU observation, attempt or original inventory")?;
    let mut originals=BTreeMap::new();
    for (name,value) in c.files {
        let contents=STANDARD.decode(value).map_err(|_|fail("Invalid original CPU encoding"))?;
        let pin=&audit.frames[&name];
        expect(contents.len()==pin.bytes && hash(&contents)==pin.sha256, "Original sender file differs from enrolled audit")?;
        originals.insert(name,contents);
    }
    let file=|name:&str|originals.get(name).map(Vec::as_slice).ok_or_else(||fail("Missing failure evidence member"));
    let start:Value=serde_json::from_slice(file("start.intent")?).map_err(storage)?;
    let create=file("create-request.pb")?;
    let create_hash=hash(create);
    let effect=p.effect(&receipt.head)?;
    let challenge=pin(&json!({"schema":"olmo-path-cpu-challenge/1","deployment_sha256":spec.deployment_sha256,"effect":effect}))?;
    let def=word(create,2)?;
    expect(create.len()<=12288 && word(create,1)?==p.cpu_deployment["app_id"].as_str().unwrap_or("").as_bytes() &&
        nested(def,1)?.last().copied()==Some(challenge.as_bytes()) &&
        start["attempt"]==spec.attempt && start["consumed_start"]==spec.start && start["consumed_head"]==receipt.head &&
        start["deployment_sha256"]==spec.deployment_sha256 && start["create_sha256"]==create_hash &&
        file("create-before-rpc.sha256")?==create_hash.as_bytes(), "Wrong original CPU transport or consumption")?;
    let started=start["started"].as_u64().ok_or_else(||fail("Missing CPU start time"))?;
    let deadline=start["deadline"].as_u64().ok_or_else(||fail("Missing CPU deadline"))?;
    expect(started>=p.cpu_not_before && deadline<=p.host_deadline && started.checked_add(spec.billable_seconds.into())==Some(deadline),
           "Wrong attempted CPU interval")?;
    let workspace=file("workspace-response.pb")?;
    let token=std::str::from_utf8(word(workspace,1)?).map_err(storage)?;
    expect(file("workspace-request.pb")?.is_empty() && !token.is_empty() && word(workspace,2)?==spec.workspace.as_bytes() &&
        pin(&json!({"schema_version":1,"profile":"rust_modal_selected_client_v1","endpoint":"https://api.modal.com",
                    "client_type":"CLIENT_TYPE_CLIENT","token_id":token}))?==p.client_reference_sha256, "Unenrolled source workspace")?;
    let sb=named(file("create-response.pb")?,1,"sb-")?;
    let task=named(file("task-response.pb")?,1,"ta-")?;
    let info=file("info-response.pb")?;
    let facts=word(info,2)?;
    let status=word(facts,4)?;
    let exit=number(status,3)?.ok_or_else(||fail("Missing failure exit code"))?;
    expect(file("task-request.pb")?==req1(1,&sb) && file("info-request.pb")?==req1(1,&task) &&
        word(info,1)?==p.cpu_deployment["app_id"].as_str().unwrap_or("").as_bytes() && word(facts,1)?==task.as_bytes() &&
        word(facts,7)?==sb.as_bytes() && number(status,1)?==Some(2) && exit>0 && exit<=255 &&
        audit.issued.as_ref().is_none_or(|v|v==&json!({"state":"acknowledged","sandbox_id":sb})) && audit.terminal["state"]=="provider_failure" &&
        audit.terminal["sandbox_id"]==sb && audit.terminal["task_id"]==task && audit.terminal["exitcode"]==exit &&
        audit.terminal["info_sha256"]==hash(info),"Foreign or nonfailure provider terminal")?;
    let a=float64(facts,2)?.ok_or_else(||fail("Missing failed task start"))?;
    let b=float64(facts,3)?.ok_or_else(||fail("Missing failed task finish"))?;
    expect(a>=started.saturating_sub(2) as f64 && b>=a && b<=(deadline+2) as f64,"Unowned terminal times")?;
    let issued=json!({"state":"acknowledged","sandbox_id":sb});
    for (prefix,summary) in [("send-send-result-",&issued),("send-observe-result-",&audit.terminal)]{
        let matching:Vec<_>=originals.iter().filter(|(n,_)|n.starts_with(prefix)).collect();
        expect(matching.len()==1 && serde_json::from_slice::<Value>(matching[0].1).map_err(storage)?==*summary,
               "Original sender summary differs")?;
    }
    let mut streams=Vec::new();
    for (tag,fd) in [("stdout",1),("stderr",2)]{
        let summary=&audit.terminal["streams"][tag];
        let digest=summary["response_sha256"].as_str().ok_or_else(||fail("Missing archive response digest"))?;
        let bytes=file(&format!("{tag}-failed-{digest}.pb"))?;
        let batches=nested(bytes,1)?;
        expect(batches.len()<64 && hash(bytes)==digest && summary["task_attributed"]==true,"Invalid archive response")?;
        let mut count=0;
        for batch in batches {
            let owners=nested(batch,1)?;
            expect(owners.len()<=1 && owners.iter().all(|o|o.is_empty() || *o==task.as_bytes()),"Wrong task in batch")?;
            for row in nested(batch,2)? {
                let named=nested(row,13)?;
                expect(named.len()<=1 && named.iter().all(|n|n.is_empty() || *n==task.as_bytes()) &&
                    (owners.contains(&task.as_bytes()) || named.contains(&task.as_bytes())) &&
                    number(row,8)?==Some(fd),"Wrong task or descriptor in failure logs")?;
                count+=1;
            }
        }
        expect(count<64 && summary["rows"]==count,"Wrong failed task log count")?;
        streams.push(digest.to_owned());
    }
    Ok(FailedCpu{attempt:spec.attempt.clone(),execution:spec.execution.clone(),consumed_start:spec.start.clone(),
        consumed_request_sha256:receipt.request_hash.clone(),deployment_sha256:spec.deployment_sha256.clone(),
        create_sha256:create_hash,capture_sha256:hash(raw),observer_sha256:hash(audit_raw),sandbox_id:sb,task_id:task,
        info_sha256:hash(info),stdout_response_sha256:streams[0].clone(),stderr_response_sha256:streams[1].clone(),status:2,exitcode:exit as i32})
}

#[cfg(test)]
mod failed_cpu_disposition {
    use super::*;
    fn specimen()->(Profile,Receipt,Value,Value){
        let f:Value=serde_json::from_str(include_str!("qualified-cpu-wire-test.json")).unwrap();
        let v:Value=serde_json::from_str(include_str!("failure-test-fixture.json")).unwrap();
        (serde_json::from_value(f["profile"].clone()).unwrap(),serde_json::from_value(f["receipt"].clone()).unwrap(),
         v["capture"].clone(),v["audit"].clone())
    }
    fn bytes(v:&Value)->Vec<u8>{lab_core::canonical_record_bytes(v).unwrap()}
    #[test]
    fn original_failed_cpu_is_payable_and_cannot_be_a_positive_receipt(){
        let (p,r,c,a)=specimen();
        let failure=verify_failure_evidence(&p,&bytes(&c),&r,&bytes(&a)).unwrap();
        assert_eq!(failure.status,2);assert_eq!(failure.exitcode,1);
        assert_eq!(failure.capture_sha256,hash(&bytes(&c)));
        assert_eq!(failure.stdout_response_sha256,hash(b""));
        assert!(verify(&p,&bytes(&c),&r).is_err());
        assert!(verify_failed(&p,&bytes(&c),&r).is_err());
    }
    #[test]
    fn only_original_charge_changes_and_failure_is_idempotent_and_blocks_gpu(){
        use lab_core::{Entity,StateReader,olmo_path_operation as op};
        use lab_accounting as acc;
        struct Rows(BTreeMap<String,Entity>);
        impl StateReader for Rows {
            fn entity(&self,k:&str)->Result<Option<Entity>,LabError>{Ok(self.0.get(k).cloned())}
        }
        let (p,r,c,a)=specimen();
        let failure=verify_failure_evidence(&p,&bytes(&c),&r,&bytes(&a)).unwrap();
        let mut rows=Rows(BTreeMap::new());
        let spec=&p.plan.cpu;
        let id=p.plan_id().unwrap();
        let initial=acc::new_first_execution(spec.execution.clone(),spec.attempt.clone(),
            acc::Money::new(spec.reservation_nano_usd).unwrap()).unwrap();
        let ledger=acc::project_first_start_consumed(&acc::project_first_claim(&initial).unwrap()).unwrap();
        let charge=op::Charge{owner_sha256:op::OWNER.into(),enrollment_sha256:id.clone(),cpu:spec.clone(),
            ledger,verified_observation:None,failure:None,consumption_request_sha256:r.request_hash.clone()};
        let mut add=|kind:&str,id:&str,value:Value|{
            let key=format!("{kind}:{id}");
            rows.0.insert(key.clone(),Entity{key,kind:kind.into(),version:1,data:value});
        };
        add("lab","control",json!({"paused":true}));
        add("olmo_path_cpu","preflight",json!(charge));
        add("olmo_recovery_enrollment",&id,json!(p.plan));
        add("olmo_recovery_cpu_start",&id,json!({"start":spec.start,"attempt":spec.attempt,"execution":spec.execution}));
        let first=op::record_failure(&rows,&p.plan,&failure).unwrap();
        assert_eq!(first.writes.len(),1); let row=first.writes.into_iter().next().unwrap();
        assert_eq!(row.key,op::ROW);assert_eq!(first.outcome["scientific_ready"],false);
        assert_eq!(first.outcome["dispatch_authorized"],false);rows.0.insert(row.key.clone(),row);
        let settled=op::current(&rows).unwrap().unwrap();
        assert!(!settled.ledger.attempts()[0].settled());
        assert_eq!(acc::execution_contribution(&settled.ledger).unwrap().reserved_nano_usd.get(),750000000);
        assert!(settled.verified_observation.is_none());assert_eq!(settled.failure.as_ref(),Some(&failure));
        assert!(op::record_failure(&rows,&p.plan,&failure).unwrap().writes.is_empty());
        let mut other=failure.clone();other.capture_sha256="0".repeat(64);
        assert!(op::record_failure(&rows,&p.plan,&other).is_err());
    }
    #[test]
    fn wrong_start_replaced_reply_or_extra_file_fails(){
        let (p,r,c,a)=specimen();
        let mut other=r.clone();other.head="0".repeat(64);
        assert!(verify_failure_evidence(&p,&bytes(&c),&other,&bytes(&a)).is_err());
        for name in ["create-request.pb","workspace-response.pb","info-response.pb","additional"]{
            let mut copy=c.clone();copy["files"][name]=json!("");
            assert!(verify_failure_evidence(&p,&bytes(&copy),&r,&bytes(&a)).is_err());
        }
    }
}

fn check_second_reservation(p:&Profile,start:&Receipt)->Result<(),LabError>{
    use lab_core::olmo_path_operation as op;
    expect(p.id()?==op::SUCCESSOR_PROFILE && p.plan_id()?==op::SUCCESSOR_PLAN &&
        start.sequence==1471 && start.head=="d3296223ec27edb713ddd3fe72e519d88fda6f4d41e1a180157604e4b2de5f40" &&
        start.command_id==p.plan.cpu.start && start.outcome==op::selected_reservation_outcome(&p.plan.cpu),
        "Missing exact replacement CPU reservation or approved capacity decision")
}

pub(super) fn verify_second_failure(p:&Profile,raw:&[u8],start:&Receipt)
    ->Result<lab_core::olmo_path_operation::FailedCpu,LabError>{
    use lab_core::olmo_path_operation as op;
    const AUDIT:&[u8]=include_bytes!("replacement_failed_cpu_audit.json");
    check_second_reservation(p,start)?;
    expect(hash(AUDIT)==op::SECOND_OBSERVER && hash(raw)==op::SECOND_CAPTURE,
           "Different original failure capsule or observer")?;
    let failure=verify_failure_evidence(p,raw,start,AUDIT)?;
    expect(failure.exitcode==1 && failure.status==2,"Different terminal failure")?;
    Ok(failure)
}

#[cfg(test)]
mod replacement_terminal_store{
    use super::*;
    use lab_core::olmo_path_operation as op;
    #[test]
    fn original_charge_requires_exact_capacity_and_accepted_head(){
        let p:Profile=serde_json::from_str(include_str!("../../lab-core/src/olmo_path_operation/successor.json")).unwrap();
        let f:Value=serde_json::from_str(include_str!("qualified-cpu-wire-test.json")).unwrap();
        let mut r:Receipt=serde_json::from_value(f["receipt"].clone()).unwrap();
        r.sequence=1471;r.head="d3296223ec27edb713ddd3fe72e519d88fda6f4d41e1a180157604e4b2de5f40".into();
        r.command_id=p.plan.cpu.start.clone();r.outcome=op::selected_reservation_outcome(&p.plan.cpu);
        check_second_reservation(&p,&r).unwrap();
        assert!(verify_second_failure(&p,b"wrong capture",&r).is_err());
        for change in ["decision_sha256","raw_native_before","raw_imported_before","source_reconciled"]{
            let mut altered=r.clone();altered.outcome["capacity_exception"][change]=Value::Null;
            assert!(check_second_reservation(&p,&altered).is_err(),"accepted {change}");
        }
        r.sequence-=1;assert!(check_second_reservation(&p,&r).is_err());
    }

    #[test]
    fn inventory_without_issued_summary_still_requires_matching_original_send_bytes(){
        let f:Value=serde_json::from_str(include_str!("qualified-cpu-wire-test.json")).unwrap();
        let v:Value=serde_json::from_str(include_str!("failure-test-fixture.json")).unwrap();
        let p:Profile=serde_json::from_value(f["profile"].clone()).unwrap();
        let r:Receipt=serde_json::from_value(f["receipt"].clone()).unwrap();
        let mut a=v["audit"].clone();let mut c=v["capture"].clone();
        let bytes=|v:&Value|lab_core::canonical_record_bytes(v).unwrap();
        a.as_object_mut().unwrap().remove("issued");
        verify_failure_evidence(&p,&bytes(&c),&r,&bytes(&a)).unwrap();
        let name=c["files"].as_object().unwrap().keys().find(|n|n.starts_with("send-send-result-")).unwrap().clone();
        let wrong=bytes(&json!({"state":"acknowledged","sandbox_id":"sb-different"}));
        a["frames"][&name]=json!({"bytes":wrong.len(),"sha256":hash(&wrong)});
        c["files"][&name]=json!(STANDARD.encode(wrong));
        assert!(verify_failure_evidence(&p,&bytes(&c),&r,&bytes(&a)).is_err());
    }
}

pub(super) fn verify_third_failure(p:&Profile,raw:&[u8],start:&Receipt)
    ->Result<lab_core::olmo_path_operation::FailedCpu,LabError>{
    use lab_core::olmo_path_operation as op;
    let original=include_bytes!("third_failed_cpu_audit.json");
    expect(p.id()?==op::THIRD_PROFILE && p.plan_id()?==op::THIRD_PLAN &&
           start.sequence==1476 && start.head=="f05d4360da7fb25a1c2a9e99aee8331b8c902b3a3512defae1c1a7e98f199b37" &&
           start.command_id==p.plan.cpu.start && start.outcome==op::third_reservation_outcome(&p.plan.cpu) &&
           hash(original)==op::THIRD_OBSERVER && hash(raw)==op::THIRD_CAPTURE,
           "Wrong third CPU terminal, original consume receipt or capacity decision")?;
    let failure=verify_failure_evidence(p,raw,start,original)?;
    expect(failure.status==2 && failure.exitcode==1,"Different third CPU terminal status")?;
    Ok(failure)
}
