use super::*;
use super::stdout::{field, Field};

pub(super) const APP: &str = "ap-pcH2icmrbpDyehSFPv7l41";
const SINCE: u64 = 1796136030;
const UNTIL: u64 = 1796136055;
const LIMIT: u64 = 8;

fn bad() -> LabError {invalid("Invalid original inspector archive response")}

fn request(task: &str, fd: u8) -> Vec<u8> {
    let mut out=Vec::new();
    super::super::proto_bytes(&mut out,1,APP.as_bytes());
    for (tag,sec) in [(2,SINCE),(3,UNTIL)]{
        let mut stamp=vec![8];super::super::varint(&mut stamp,sec);
        super::super::proto_bytes(&mut out,tag,&stamp);
    }
    out.extend([0x20,LIMIT as u8,0x28,fd]);
    super::super::proto_bytes(&mut out,8,task.as_bytes());
    out
}

fn decode_row(mut bytes:&[u8],fd:u8)->Result<Vec<u8>,LabError>{
    let (mut data,mut descriptor,mut nanos,mut seconds)=(None,None,None,None);
    let (mut container,mut container_name)=(None,None);
    while !bytes.is_empty(){
        let prior=bytes;
        match field(&mut bytes)? {
            (1,Field::Bytes(v)) if data.is_none()=>data=Some(v),
            (7,Field::Fixed) if seconds.is_none() && prior.first()==Some(&0x39) && prior.len()-bytes.len()==9=>{
                seconds=Some(f64::from_le_bytes(prior[1..9].try_into().unwrap()));
            }
            (8,Field::Int(v)) if descriptor.is_none()=>descriptor=Some(v),
            (12,Field::Int(v)) if nanos.is_none()=>nanos=Some(v),
            (13,Field::Bytes(v)) if container.is_none()=>container=Some(v),
            (14,Field::Bytes(v)) if container_name.is_none()=>container_name=Some(v),
            // Conflicting identifiers and unrelated rows are refused even when the payload matches.
            _=>return Err(bad())
        }
    }
    let (data,ts,ns)=(data.ok_or_else(bad)?,seconds.ok_or_else(bad)?,nanos.ok_or_else(bad)?);
    if descriptor!=Some(fd as u64) || container.is_some_and(|v|v!=TASK.as_bytes()) ||
        container_name.is_some_and(|v|v!=b"main") || !(SINCE*1_000_000_000..UNTIL*1_000_000_000).contains(&ns) ||
        !ts.is_finite() || !(SINCE as f64..UNTIL as f64).contains(&ts) ||
        (ts-ns as f64/1e9).abs()>0.000001 || std::str::from_utf8(data).is_err(){
        return Err(bad());
    }
    Ok(data.to_vec())
}

// Historical archive entry labels are opaque. This unary operation does not resume from one.
fn ident(raw:&[u8])->bool { !raw.is_empty() && raw.len()<=1024 && std::str::from_utf8(raw).is_ok() }

pub(super) fn output(op:&Operation,task:&str,fd:u8)->Result<Vec<u8>,LabError>{
    let (count,digest)=match fd {
        1=>(2569,"8b50c19f18a2d267fb51b9f48f424cc050620edda8c15e52fd2dc91de80a6d62"),
        2=>(130,"d689a845bbc2b6d8c42071f29e584d6dcf3439ccb8590231577a2db25c809b4e"),
        _=>return Err(bad()),
    };
    if task!=TASK {return Err(bad());}
    let response=create::rpc_response(op,"AppFetchLogs",&request(task,fd),count+65536)?;
    let mut payload=response.as_slice();
    let (1,Field::Bytes(mut batch))=field(&mut payload)? else {return Err(bad());};
    // Exactly one batch and one item, strictly below the server's row limit.
    if !payload.is_empty(){return Err(bad());}
    let (mut owner,mut row,mut entry)=(None,None,None);
    while !batch.is_empty(){
        match field(&mut batch)? {
            (1,Field::Bytes(v)) if owner.is_none()=>owner=Some(v),
            (2,Field::Bytes(v)) if row.is_none()=>row=Some(decode_row(v,fd)?),
            (5,Field::Bytes(v)) if entry.is_none()=>entry=Some(v),
            _=>return Err(bad()),
        }
    }
    let out=row.ok_or_else(bad)?;
    if owner!=Some(task.as_bytes()) || !entry.is_some_and(ident) || out.len()!=count || sagrada_lab::sha256(&out)!=digest {
        return Err(invalid("Archived original result has different owner, bytes or row metadata"));
    }
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Partial {
    schema:String, query_sha256:String, complete:bool, account:IncompleteRpc, task:IncompleteRpc, wait:IncompleteRpc,
    #[serde(deserialize_with="Option::<IncompleteRpc>::deserialize")] stderr:Option<IncompleteRpc>,
    #[serde(deserialize_with="Option::<IncompleteRpc>::deserialize")] stdout:Option<IncompleteRpc>,
    failure_phase:String,failure_reason:String,
}
pub(super) fn unpack(raw:&[u8],q:&[u8])->Result<Reply<Operation>,LabError>{
    let (len,body)=raw.split_at_checked(4).ok_or_else(bad)?;
    if body.is_empty() || body.len()>super::super::MAX_FRAME || u32::from_be_bytes(len.try_into().unwrap()) as usize!=body.len(){return Err(bad());}
    let completion:Completion=serde_json::from_slice(body).map_err(|_|bad())?;
    if completion.complete{return serde_json::from_slice(body).map_err(|_|bad());}
    let p:Partial=serde_json::from_slice(body).map_err(|_|bad())?;
    if p.complete || p.schema!="olmo-native-readback-archive/3" || p.query_sha256!=sagrada_lab::sha256(q) ||
        !p.account.matches("TokenInfoGet") || !p.task.matches("SandboxGetTaskId") || !p.wait.matches("SandboxWait") ||
        p.stderr.as_ref().is_some_and(|r|!r.matches("AppFetchLogs")) || p.stdout.as_ref().is_some_and(|r|!r.matches("AppFetchLogs")) ||
        !matches!(p.failure_phase.as_str(),"open_client"|"account"|"sender_check"|"task"|"wait"|"stderr"|"stdout"|"close_client"|"deadline") ||
        !matches!(p.failure_reason.as_str(),"deadline"|"cancelled"|"selection"|"rpc_failure"|"wrong_task"|"unsuccessful_wait"|"archive_refused"|"cleanup"){
        return Err(bad());
    }
    Err(invalid(&format!("Archive observation incomplete during {} ({})",p.failure_phase,p.failure_reason)))
}
