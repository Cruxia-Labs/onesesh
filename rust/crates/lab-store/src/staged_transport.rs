//! Deterministic Modal SandboxCreate for the one staged OLMo transport profile.
use lab_core::{canonical_record_bytes, validate_digest, LabError};
use serde_json::{json, Value};
use std::collections::BTreeSet;

pub(crate) const PROFILE: &str = include_str!("staged_bundle.sha256");
pub(crate) const WIRE_LIMIT: usize = 12 * 1024;
const BUNDLE: &[u8] = include_bytes!("staged_bundle.json");
const REPAIRED_PROFILE: &str = "0464d8bdd4da3ee5396fe9feb5cede4973a5c04b0c6fcc4753d9e71fefec3ae4";
const REPAIRED_BUNDLE: &[u8] = include_bytes!("staged_bundle_with_site_path.json");
const IDENTITY_PROFILE:&str="159051f504a88f1b2c2e3c2d3b41a599f1891bffc9b6472e25b14831164fea31";
const IDENTITY_BUNDLE:&[u8]=include_bytes!("staged_bundle_worker_identity.json");

const MOUNT_PROFILE:&str=lab_core::olmo_path_operation::FOURTH_TRANSPORT;
const MOUNT_BUNDLE:&[u8]=include_bytes!("staged_bundle_worker_mount.json");
pub(crate) fn supports(profile: &str) -> bool {
    matches!(profile, PROFILE | REPAIRED_PROFILE | IDENTITY_PROFILE | MOUNT_PROFILE)
}

fn selected_bundle(profile: &str) -> Result<&'static [u8], LabError> {
    let bytes = match profile {
        PROFILE => BUNDLE,
        REPAIRED_PROFILE => REPAIRED_BUNDLE,
        IDENTITY_PROFILE => IDENTITY_BUNDLE,
        MOUNT_PROFILE => MOUNT_BUNDLE,
        _ => return Err(invalid("Unregistered staged transport")),
    };
    check(sagrada_lab::sha256(bytes) == profile, "Staged source hash differs")?;
    Ok(bytes)
}

fn invalid(s:&str)->LabError { LabError::Invalid(s.into()) }
fn check(b:bool,s:&str)->Result<(),LabError> { if b { Ok(()) } else { Err(invalid(s)) } }
fn text<'a>(doc:&'a Value,key:&str)->Result<&'a str,LabError> {
    doc[key].as_str().ok_or_else(||invalid("Missing staged role string"))
}
fn n(doc:&Value,key:&str)->Result<u64,LabError> {
    doc[key].as_u64().ok_or_else(||invalid("Missing staged resource bound"))
}
fn keys(doc:&Value,expected:&[&str])->Result<(),LabError> {
    let o=doc.as_object().ok_or_else(||invalid("Missing staged object"))?;
    check(o.keys().map(String::as_str).collect::<BTreeSet<_>>()==expected.iter().copied().collect(),
          "Unexpected staged fields")
}
fn hash(doc:&Value)->Result<String,LabError> { Ok(sagrada_lab::sha256(&canonical_record_bytes(doc)?)) }
fn hexid(value:&str,prefix:&str,count:usize)->bool {
    value.strip_prefix(prefix).is_some_and(|s|s.len()==count && s.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
}
fn provider_id(v:&str,prefix:&str)->bool {
    v.strip_prefix(prefix).is_some_and(|s|(1..=120).contains(&s.len()) &&
        s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')))
}
fn varint(out:&mut Vec<u8>,mut x:u64) {
    while x>=128 {out.push(x as u8|128);x>>=7;} out.push(x as u8);
}
fn num(out:&mut Vec<u8>,field:u64,x:u64) {varint(out,field<<3);varint(out,x);}
fn bytes(out:&mut Vec<u8>,field:u64,b:&[u8]) {
    varint(out,(field<<3)|2);varint(out,b.len() as u64);out.extend_from_slice(b);
}
fn sel(role:&str,selection:&Value)->Result<(),LabError> {
    if role=="preflight" {return check(selection.is_null(),"CPU accepts no future selection");}
    let mut expected=vec!["scratch_writer_root","publication_root"];
    if role.starts_with("read_") {expected.push("checkpoint");}
    keys(selection,&expected)?;
    for k in &expected[..2] {
        let p=text(selection,k)?;
        check(p.len()>1 && p.len()<=512 && p.starts_with('/') && !p.ends_with('/') &&
              p.split('/').skip(1).all(|s|!s.is_empty()&&s!="."&&s!="..") &&
              p.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'/'|b'_'|b'.'|b'-')), "Invalid staged path")?;
    }
    if role.starts_with("read_") {
        let ck=&selection["checkpoint"];
        keys(ck,&["writer_execution_id","writer_attempt_id","reference_id","reference_sha256","bytes"])?;
        validate_digest(text(ck,"reference_sha256")?)?;
        check(hexid(text(ck,"writer_execution_id")?,"exec_",32)&&hexid(text(ck,"writer_attempt_id")?,"attempt_",32)
              &&hexid(text(ck,"reference_id")?,"backend_checkpoint_",64)
              &&(1..=i64::MAX as u64).contains(&n(ck,"bytes")?),"Invalid staged checkpoint reference")?;
    }
    Ok(())
}
pub(crate) fn cpu_challenge(d:&Value,e:&Value)->Result<String,LabError> {
    hash(&json!({"schema":"olmo-path-cpu-challenge/1","deployment_sha256":hash(d)?,"effect":e}))
}
pub(crate) fn render(d:&Value,role:&str,e:&Value,selection:&Value,numerical:Option<&Value>)->Result<Vec<u8>,LabError>{
    let cpu=role=="preflight";
    check(matches!(role,"preflight"|"parent"|"writer"|"read_update2"|"read_update3")
          , "Unknown staged role")?;
    let profile = text(d, "staged_transport_sha256")?;
    let bundle:Value=serde_json::from_slice(selected_bundle(profile)?).map_err(|_|invalid("Invalid staged release"))?;
    check(d["image_manifest_sha256"]==bundle["image_manifest_sha256"],"Worker image differs")?;
    for (key,prefix) in [("app_id","ap-"),("image_id","im-"),("workspace_id","ac-")]{
        check(provider_id(text(d,key)?,prefix),"Wrong provider identifier")?;
    }
    keys(&d["volumes"],&["assets","scratch","publication"])?;
    let ids:Vec<_>=["assets","scratch","publication"].iter().map(|k|text(&d["volumes"],k)).collect::<Result<_,_>>()?;
    check(ids.iter().all(|s|provider_id(s,"vo-"))&&ids.iter().collect::<BTreeSet<_>>().len()==3,"Invalid volume selection")?;
    keys(e,&["authority_generation","execution_id","attempt_id","worker_id","claim_command_id","claim_head","consumption_command_id"])?;
    validate_digest(text(e,"claim_head")?)?;
    for v in e.as_object().unwrap().values(){
        check(v.as_str().is_some_and(|s|(1..=256).contains(&s.len()) && s.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'.'|b':'|b'-'))),"Invalid effect")?;
    }
    sel(role,selection)?;
    let (cores,mem,timeout)=(n(d,"cpu_milli")?,n(d,"memory_mib")?,n(d,"timeout_seconds")?);
    if cpu {
        check(cores==1000&&mem==2048&&timeout==600&&n(d,"maximum_billable_seconds")?==900
              && n(d,"reservation_nano_usd")?==(match profile {MOUNT_PROFILE=>85_000_000,IDENTITY_PROFILE=>250_000_000,_=>750_000_000})&&d["gpu"].is_null()&& d["schema"]=="olmo-path-preflight-deployment/1","CPU bounds differ")?;
    } else {
        check(d["schema"]==(if role=="parent" {"olmo-gpu-parent-deployment/1"} else {"olmo-gpu-stage-deployment/1"})
              &&(role=="parent"||d["role"]==role)&& matches!(text(d,"gpu")?,"A100-40GB"|"A100-80GB"|"L40S"|"H100")
              &&(1..=64000).contains(&cores)&&(128..=262144).contains(&mem)&&(1..=3600).contains(&timeout),"GPU bounds differ")?;
    }
    let pack=&bundle["roles"][role];
    let selection_raw=String::from_utf8(canonical_record_bytes(selection)?).map_err(|_|invalid("Invalid UTF8 selection"))?;
    let mut args=vec!["/opt/venv/bin/python","-I","-S","-B","-c",text(&bundle,"loader")?,text(pack,"compressed_sha256")?,
                      &text(pack,"encoded")?[..5000],&text(pack,"encoded")?[5000..],role,&selection_raw];
    let mut sandbox=Vec::new(); let mut network=Vec::new();
    let challenge;let endpoint;
    if cpu { challenge=cpu_challenge(d,e)?;args.push(&challenge); }
    if matches!(role,"writer"|"read_update2"|"read_update3"){
        let a=numerical.ok_or_else(||invalid("Numerical inputs absent"))?;
        keys(a,&["request","parent","runtime"])?;
        for k in ["request","parent","runtime"] {validate_digest(text(a,k)?)?;}
        endpoint=hash(&d["publication_endpoint"])?;
        args.extend([role,text(e,"execution_id")?,text(e,"attempt_id")?,text(e,"claim_command_id")?,text(e,"claim_head")?,
                     text(a,"request")?, &endpoint, text(a,"parent")?,text(a,"runtime")?]);
        let cidr=text(d,"publication_ipv4_cidr")?;
        let addr:std::net::Ipv4Addr=cidr.strip_suffix("/32").ok_or_else(||invalid("Bound report IP missing"))?
            .parse().map_err(|_|invalid("Invalid publication IP"))?;
        check(!(addr.is_loopback()||addr.is_link_local()||addr.is_multicast()||addr.is_unspecified()||addr.is_broadcast()),"Invalid report address")?;
        num(&mut network,1,3);bytes(&mut network,2,cidr.as_bytes());
    } else {
        check(numerical.is_none(),"Unexpected numerical inputs")?;num(&mut network,1,2);
    }
    for arg in args {bytes(&mut sandbox,1,arg.as_bytes());}
    bytes(&mut sandbox,3,text(d,"image_id")?.as_bytes());
    let mut resources=Vec::new();num(&mut resources,2,mem);num(&mut resources,3,cores);
    if !cpu{let mut gpu=Vec::new();num(&mut gpu,2,1);bytes(&mut gpu,4,text(d,"gpu")?.as_bytes());bytes(&mut resources,4,&gpu);}
    num(&mut resources,5,mem);num(&mut resources,7,cores);bytes(&mut sandbox,5,&resources);num(&mut sandbox,7,timeout);
    for (key,path) in [("assets","/model-source/olmo"),("scratch","/scratch/olmo"),("publication","/published/olmo")]{
        if key=="scratch"&&role.starts_with("read_"){continue;}
        let ro=key=="assets" || (key=="publication"&&role!="writer") || (key=="scratch"&&role=="parent");
        let mut mount=Vec::new();bytes(&mut mount,1,text(&d["volumes"],key)?.as_bytes());bytes(&mut mount,2,path.as_bytes());
        if ro{num(&mut mount,4,1);}bytes(&mut sandbox,13,&mount);
    }
    bytes(&mut sandbox,22,&network);bytes(&mut sandbox,28,b"gvisor");
    let name=hash(&json!({"deployment_sha256":hash(d)?,"effect":e,"role":role,"selection_sha256":hash(selection)?,
                          "numerical":numerical,"transport":profile}))?;
    bytes(&mut sandbox,30,name.as_bytes());
    let mut request=Vec::new();bytes(&mut request,1,text(d,"app_id")?.as_bytes());bytes(&mut request,2,&sandbox);
    check(request.len()<=WIRE_LIMIT,"Staged request exceeds registered limit")?;
    Ok(request)
}
/// Reconstruct from the original enrolled deployment and the ticket retained at
/// dispatch. An unrelated sender or an archival caller cannot select a larger bound.
pub(crate) fn owned_wire(sender:&Value,outer:&Value,role:lab_core::olmo::Role)->Result<Option<Vec<u8>>,LabError>{
    let dep=&sender["deployment"];
    let t=&outer["ticket"];
    if dep.get("staged_transport_sha256").is_none() {
        check(t.get("staged_transport_sha256").is_none()&&t.get("staged_worker_selection").is_none(),
              "Unexpected staged ticket on legacy sender")?;
        return Ok(None);
    }
    check(text(t,"staged_transport_sha256")? == text(dep,"staged_transport_sha256")? &&
          text(t,"deployment_sha256")?==hash(dep)?&&t["workspace_id"]==dep["workspace_id"]&&
          t["reservation_nano_usd"]==dep["reservation_nano_usd"],"Staged custody deployment mismatch")?;
    let mut e=serde_json::Map::new();
    for k in ["authority_generation","execution_id","attempt_id","worker_id","claim_command_id","claim_head","consumption_command_id"]{
        e.insert(k.into(),Value::String(text(t,k)?.into()));
    }
    let selection=t.get("staged_worker_selection").ok_or_else(||invalid("No original worker selection"))?;
    let numerical=if role==lab_core::olmo::Role::Parent{
        check(outer["schema"]=="olmo-gpu-probe-sidecar-request/1"&& t["request_sha256"]==lab_core::olmo::PARENT
              &&t.get("role").is_none(),"Wrong staged parent custody")?;
        None
    }else{
        check(role.numerical()&&outer["schema"]=="olmo-gpu-numerical-sidecar-request/1"&&t["role"]==role.label()&&
              dep["role"]==role.label()&&t["publication_endpoint_sha256"]==hash(&dep["publication_endpoint"])?,
              "Wrong staged numerical custody")?;
        Some(json!({"request":t["request_sha256"],"parent":t["parent_tensor_sha256"],"runtime":t["runtime_sha256"]}))
    };
    Ok(Some(render(dep,role.label(),&Value::Object(e),selection,numerical.as_ref())?))
}

#[cfg(test)]
mod staged_tests {
    use super::*;
    use lab_core::olmo::{self,Role};

    #[test]
    fn staged_gpu_and_cpu_match_exact_registered_modal_sdk_wires() {
        let fixture:Value=serde_json::from_slice(include_bytes!("staged_tests.json")).unwrap();
        assert_eq!(fixture["staged_transport_sha256"],PROFILE);
        for row in fixture["roles"].as_array().unwrap() {
            let x=&row["input"];
            let wire=render(&x["deployment"],x["role"].as_str().unwrap(),&x["effect"],&x["selection"],
                            x.get("numerical").filter(|v|!v.is_null())).unwrap();
            assert_eq!(wire.len(),row["bytes"].as_u64().unwrap() as usize);
            assert_eq!(sagrada_lab::sha256(&wire),row["sha256"]);
        }
    }

    #[test]
    fn staged_custody_rejects_wrong_profile_and_changed_effect_and_future_selection() {
        let f:Value=serde_json::from_slice(include_bytes!("staged_tests.json")).unwrap();
        for row in f["roles"].as_array().unwrap() {
            let x=&row["input"];
            let role=match x["role"].as_str().unwrap(){
                "parent"=>Role::Parent,"writer"=>Role::Writer,"read_update2"=>Role::ReadUpdate2,
                "read_update3"=>Role::ReadUpdate3,_=>continue
            };
            let d=&x["deployment"];
            let mut t=x["effect"].clone();
            t["staged_worker_selection"]=x["selection"].clone();
            t["staged_transport_sha256"]=json!(PROFILE);
            t["deployment_sha256"]=json!(hash(d).unwrap());
            t["workspace_id"]=d["workspace_id"].clone();
            t["reservation_nano_usd"]=d["reservation_nano_usd"].clone();
            let schema=if role==Role::Parent {
                t["request_sha256"]=json!(olmo::PARENT);
                "olmo-gpu-probe-sidecar-request/1"
            } else {
                t["request_sha256"]=x["numerical"]["request"].clone();
                t["parent_tensor_sha256"]=x["numerical"]["parent"].clone();
                t["runtime_sha256"]=x["numerical"]["runtime"].clone();
                t["publication_endpoint_sha256"]=json!(hash(&d["publication_endpoint"]).unwrap());
                t["role"]=json!(role.label());
                "olmo-gpu-numerical-sidecar-request/1"
            };
            let sender=json!({"deployment":d});
            let outer=json!({"ticket":t,"schema":schema});
            let check_ticket=|o:&Value|owned_wire(&sender,o,role);
            let wire=check_ticket(&outer).unwrap().unwrap();
            assert_eq!(sagrada_lab::sha256(&wire),row["sha256"]);
            let mut other=outer.clone();
            other["ticket"]["staged_worker_selection"]["publication_root"]=json!("/different");
            assert_ne!(wire, check_ticket(&other).unwrap().unwrap());
            other=outer.clone(); other["ticket"]["claim_head"]=json!("0".repeat(64));
            assert_ne!(wire,check_ticket(&other).unwrap().unwrap());
            other=outer.clone(); other["ticket"].as_object_mut().unwrap().remove("staged_transport_sha256");
            assert!(check_ticket(&other).is_err());
            let mut old=sender.clone(); old["deployment"].as_object_mut().unwrap().remove("staged_transport_sha256");
            assert!(owned_wire(&old,&outer,role).is_err());
        }
    }
}
