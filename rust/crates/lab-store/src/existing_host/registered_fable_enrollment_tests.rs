//! Isolated, offline paid-enrollment test. The two predecessor activation rows
//! are explicit synthetic fixtures. The opening, exposure, session, context,
//! private original, paid event and its receipt are produced by their native paths.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{activation as a, reserved_paid as paid};
use std::{fs, os::unix::fs::{OpenOptionsExt, PermissionsExt}, io::Write, path::PathBuf};

const INITIAL: &str = "de7154098ff8187dc9896b7cea36f5be67228d86c8c0381c1ed7f6942ab036ac";
const OUTPUT: u32 = 4096;
const AMOUNT: i64 = 11_225_280_000;
const CAP: &str = "registered-fable";
fn digest(raw: &[u8]) -> String { sagrada_lab::sha256(raw) }
fn frozen(path: &Path, data: &[u8], mode: u32) {
    let mut file = fs::OpenOptions::new().create_new(true).write(true).mode(mode).open(path).unwrap();
    file.write_all(data).unwrap();
    file.sync_all().unwrap();
}
fn request() -> Vec<u8> {
    let root = PathBuf::from(std::env::var_os("LAB_FABLE_REGISTERED_INPUTS").expect("public registered input directory"));
    let raw = fs::read(root.join("u1.json")).unwrap();
    assert_eq!((raw.len(), digest(&raw)), (673_938, INITIAL.into()));
    raw
}

fn verify_request_boundaries(original: &Value, document: &paid::EnrollmentDocument, initial: &[u8]) {
    let public=PathBuf::from(std::env::var_os("LAB_FABLE_REGISTERED_INPUTS").unwrap());
    let small=fs::read(public.join("u2.json")).unwrap();
    assert_eq!((small.len(),digest(&small)),(12_767,"7cf2b22c81d84b71b6af683f75bff024019d99b23b3661a26012fbd833466205".into()));
    let mut wire:Value=serde_json::from_slice(initial).unwrap();
    // The generated wire retains U1's native tool declarations and envelope.
    let maximum=4*1024*1024;
    wire["messages"][0]["content"]=json!("");
    let padding=maximum - lab_core::canonical_artifact_record_bytes_v1(&wire).unwrap().len();
    wire["messages"][0]["content"]=json!("x".repeat(padding));
    let large=lab_core::canonical_artifact_record_bytes_v1(&wire).unwrap();
    assert_eq!(large.len(),maximum);
    let mut oversize=large.clone();
    oversize.push(b' ');
    let encoded_raw=|raw:&[u8]|json!({"base64":STANDARD.encode(raw),"size_bytes":raw.len(),"sha256":digest(raw)});
    for (bytes,accepted) in [(&small,true),(&large,true),(&oversize,false)] {
        let mut d=document.clone();
        let paid::Selection::SessionProvider{initial_request_sha256,..}=&mut d.selection else {panic!("owned session")};
        *initial_request_sha256=digest(bytes);
        let mut wrapped=original.clone();
        let sess=STANDARD.decode(wrapped["session"]["base64"].as_str().unwrap()).unwrap();
        let mut s:Value=serde_json::from_slice(&sess).unwrap();
        s["enrollment_template"]["selection"]["initial_request_sha256"]=json!(digest(bytes));
        let session=lab_core::canonical_record_bytes(&s).unwrap();
        d.cost_policy_sha256=digest(&session);
        wrapped["session"]=encoded_raw(&session);
        wrapped["initial_request"]=encoded_raw(bytes);
        let encoded=paid::qualification_original_bytes_v1(&wrapped).unwrap();
        if bytes.len()==small.len(){assert_eq!(lab_core::canonical_record_bytes(&wrapped).unwrap(),encoded);}
        if bytes.len()==maximum{assert!(encoded.len()>maximum);}
        assert_eq!(crate::fable_policy::verify_original(&encoded,&d).is_ok(),accepted,"wire {} bytes",bytes.len());
    }
}

// Reconstruct the exact native context with ordinary commands from the public wire.
fn open_investigator(seed: &mut ProvenanceSeed, raw: &[u8]) {
    let wire: Value = serde_json::from_slice(raw).unwrap();
    let prompt: Value = serde_json::from_str(wire["messages"][0]["content"].as_str().unwrap()).unwrap();
    let first = &prompt["owner_messages"][0];
    let message = first["message_id"].as_str().unwrap();
    ordinary(seed,"session","session.create",json!({"session_id":"paid-session"}),&["session:paid-session"]);
    ordinary(seed,"investigation","investigation.create",json!({"session_id":"paid-session","investigation_id":INVESTIGATION,"question":"Test the registered opening."}),&["investigation:paid-investigation"]);
    ordinary(seed,"message","message.append",json!({"session_id":"paid-session","message_id":message,"content":first["text"]}),&[&format!("message:{message}")]);
    let plan=retained(seed,&json!({"test":"registered-opening"}));
    ordinary(seed,"plan","plan.accept",json!({"investigation_id":INVESTIGATION,"plan_sha256":plan}),&[]);
    ordinary(seed,"mode","investigation.mode",json!({"investigation_id":INVESTIGATION,"mode":"execution"}),&[]);
    let materials=prompt["materials"].as_array().unwrap();
    let grants: Vec<String>=serde_json::from_value(wire["tools"][0]["input_schema"]["properties"]["grant_id"]["enum"].clone()).unwrap();
    for id in &grants {
        let item=materials.iter().find(|m| m["id"]==format!("grant:{id}"));
        let body=item.map_or(first["text"].as_str().unwrap(),|m|m["content"].as_str().unwrap()).as_bytes();
        let source=seed.seed.store.artifacts().put(body).unwrap();
        if let Some(item)=item {assert_eq!(source.sha256,item["sha256"]);}
        grant(seed,id,&source.sha256);
    }
    let selected:Vec<_>=materials.iter().map(|m|m["id"].clone()).collect();
    let c=cmd(seed,"context","context.retain",json!({"context_id":CONTEXT,"investigation_id":INVESTIGATION,
        "message_ids":[message],"inventory_grant_ids":grants,"include_scientific_head":false,"route":"anthropic_direct",
        "max_output_tokens":OUTPUT,"max_source_bytes":1048576,"ordered_ids":selected,"pinned_ids":[],"excluded_ids":[],
        "tool_policy":{"schema_version":1,"profile":lab_core::investigator_tools::PROFILE,"evidence_grant_ids":grants,
        "executions":[],"max_result_bytes":1048576}}),vec![format!("research_context:{CONTEXT}")]);
    let crate::context::ContextAdmission::Pending(s)=seed.seed.store.context_admission(&c).unwrap() else {panic!("new context")};
    seed.seed.store.execute_context(s.compile().unwrap()).unwrap();
    assert_eq!(seed.seed.store.entity(&format!("research_context:{CONTEXT}")).unwrap().unwrap().data["request_sha256"], INITIAL);
    let c=cmd(seed,"owner","investigator.open",json!({"investigator_id":AGENT,"context_id":CONTEXT,"allowance":4}),vec![format!("investigator_session:{AGENT}")]);
    investigator(seed,&c);
}

fn issuer_files(seed: &mut ProvenanceSeed, loaded: &crate::provider_release::LoadedRelease, from:u64, until:u64) -> Vec<u8> {
    let release=loaded.config().release.release_sha256.clone();
    let account=loaded.config().release.account_references["anthropic_direct"].clone();
    let doc=&mut seed.activation;
    doc.schema_version=4;
    doc.profile=a::COMPOSITE_PROFILE.into();
    doc.capabilities=vec![
        a::Capability::Tiny{capability_id:"generated-tiny".into(),adapter_release_sha256:a::MIXED_TRAIN.into(),
          evaluation_release_sha256:Some(a::MIXED_DRAW.into()),target_enrollment_sha256:"3".repeat(64),
          maximum_input_bytes:1024,maximum_output_bytes:1024,maximum_timeout_seconds:60,maximum_reservation_nano_usd:lab_accounting::Money::ZERO},
        a::Capability::Provider{capability_id:CAP.into(),route:"anthropic_direct".into(),model:"claude-fable-5-1".into(),
          continuation_format:"anthropic_messages_v1".into(),adapter_release_sha256:release,
          account_reference:account,target_enrollment_sha256:"4".repeat(64),cost_bound_policy_sha256:"0".repeat(64),
          maximum_timeout_seconds:60,maximum_request_bytes:4*1024*1024,maximum_output_tokens:OUTPUT,
          minimum_reservation_nano_usd:lab_accounting::Money::new(AMOUNT).unwrap(),maximum_reservation_nano_usd:lab_accounting::Money::new(AMOUNT).unwrap()}];
    let (issuer,mut roles,dummy)=crate::fable_policy::generated_issuer_fixture(doc,CAP,loaded.config_bytes(),from,until,4).unwrap();
    let mut issuer:Value=serde_json::from_slice(&issuer).unwrap();
    // Match the aggregate scale of the real issuer's public role lengths.
    // Only generated inert documentation is placed in the private proof.
    roles.insert("tariff".into(),vec![b'x';90_000]);
    let mut applicable:Value=serde_json::from_slice(&roles["applicability"]).unwrap();
    applicable["tariff_original_sha256"]=json!(digest(&roles["tariff"]));
    roles.insert("applicability".into(),record(&applicable).unwrap());
    for (name,body) in &roles {
        issuer["originals"][name]=json!(digest(body));
        frozen(&Path::new(crate::fable_policy::ISSUER_ROOT).join(name),body,0o440);
    }
    let raw=record(&issuer).unwrap();
    let a::Capability::Provider{cost_bound_policy_sha256,..}=&mut doc.capabilities[1] else{unreachable!()};
    *cost_bound_policy_sha256=digest(&raw);
    a::validate_document(doc).unwrap();
    frozen(Path::new(crate::fable_policy::ISSUER_PATH),&raw,0o440);
    frozen(Path::new(&loaded.config().credentials["anthropic_direct"].credential_file),&dummy,0o600);
    raw
}

#[test]
#[ignore="requires the exact public U1 packet, disposable root Linux and an empty /etc/research-lab tmpfs"]
fn registered_u1_native_enrollment_commits_and_replays_private_original() {
    let etc=Path::new("/etc/research-lab");
    assert_eq!(unsafe{libc::geteuid()},0);
    assert_eq!(fs::read_dir(etc).unwrap().count(),0);
    for name in [crate::fable_policy::ISSUER_ROOT,crate::fable_policy::SESSIONS_ROOT] {
        fs::create_dir(name).unwrap();
        fs::set_permissions(name,fs::Permissions::from_mode(0o750)).unwrap();
    }
    let raw=request();
    let mut seed=ProvenanceSeed::at_from("01234567-89ab-cdef-0123-456789abcdef",None,
        Some(super::super::staged_lifecycle_linux_tests::source()));
    enroll_retained_exposure(&mut seed);
    open_investigator(&mut seed,&raw);
    seed.seed.store.verify().unwrap();
    let (_sender_files,config)=crate::provider_release::tests::fixture();
    let loaded=crate::provider_release::LoadedRelease::load(&config).unwrap();
    let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let (from,until)=(now-1,now+1200);
    let issuer=issuer_files(&mut seed,&loaded,from,until);
    let act=a::document_id(&seed.activation).unwrap();
    let pred=seed.seed.store.info().unwrap();
    let active=a::ActivationData{activation_id:act.clone(),document:seed.activation.clone(),fence:seed.fence.clone(),origin_sha256:"5".repeat(64)};
    // The test boundary begins with an already selected synthetic activation.
    // Neither the enrollment under test nor any of its writes is seeded.
    for (kind,id,value) in [
        ("authority_activation",act.clone(),serde_json::to_value(active).unwrap()),
        ("authority_activation_current",seed.seed.handoff.handoff_id.clone(),json!({"handoff_id":seed.seed.handoff.handoff_id,"activation_id":act,"active":true}))
    ] {
        let key=format!("{kind}:{id}");
        seed.seed.store.connection.execute("INSERT INTO entities(key,kind,version,data_json,updated_sequence) VALUES(?1,?2,1,?3,?4)",
            rusqlite::params![key,kind,value.to_string(),i64::try_from(pred.sequence).unwrap()]).unwrap();
    }
    let (doc,session)=seed.paid_session_declaration(CAP,AGENT,CONTEXT,INITIAL,loaded.config_bytes(),&issuer,from,until,4);
    frozen(&Path::new(crate::fable_policy::SESSIONS_ROOT).join(format!("{}.json",doc.cost_policy_sha256)),&session,0o440);
    let enrollment=retained(&seed,&serde_json::to_value(&doc).unwrap());
    let command=cmd(&seed,"registered-enrollment","reserved_paid.enroll",json!({"enrollment_sha256":enrollment}),
        vec![format!("reserved_paid_enrollment:{enrollment}"),format!("reserved_paid_revocation:{enrollment}")]);
    let mut before=crate::MemoryState::default();
    for key in command.preconditions.keys() {
        if let Some(e)=seed.seed.store.entity(key).unwrap(){before.entities.insert(key.clone(),e);}
    }
    let crate::reserved_paid::Admission::Pending(snapshot)=seed.seed.store.reserved_paid_admission(&command).unwrap() else {panic!("fresh")};
    let captured=seed.seed.store.capture_fable_cost_qualification_for(&doc).unwrap();
    let qualified=crate::fable_policy::qualify_captured(&doc,captured,&loaded).unwrap();
    let verified=snapshot.verify_enrollment(&qualified).unwrap();
    let receipt=seed.seed.store.execute_reserved_paid(verified).unwrap();
    assert_eq!(receipt.outcome["dispatch_authorized"],false);
    assert_eq!(receipt.sequence,pred.sequence+1);
    let crate::reserved_paid::Admission::Retained(same)=seed.seed.store.reserved_paid_admission(&command).unwrap() else {panic!("retained")};
    assert_eq!(receipt,same);
    let db=PathBuf::from(seed.seed.store.connection.path().unwrap());
    let archives=seed.seed.store.private_archives.root().to_owned();
    let artifacts=seed.seed.store.artifacts().root().to_owned();
    let _keep_upstream=seed.suspend(); // drops Store, including SQLite writer lock
    let db=rusqlite::Connection::open_with_flags(db,rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    assert_eq!(crate::read_receipt(&db,&command.command_id).unwrap(),Some(receipt.clone()));
    let bytes:String=db.query_row("SELECT event_json FROM events WHERE sequence=?1",[i64::try_from(receipt.sequence).unwrap()],|r|r.get(0)).unwrap();
    let event:crate::Event=serde_json::from_str(&bytes).unwrap();
    let archives=lab_artifacts::ArchiveStore::open(&archives).unwrap();
    let artifacts=lab_artifacts::ArtifactStore::open(&artifacts).unwrap();
    let replay=crate::reserved_paid::replay(&command,&before,&artifacts,&archives,&event.generation,&event.writes).unwrap();
    assert_eq!((replay.writes,replay.outcome),(event.writes.clone(),event.outcome));
    let data:paid::EnrollmentData=serde_json::from_value(event.writes.iter().find(|e|e.kind=="reserved_paid_enrollment").unwrap().data.clone()).unwrap();
    let origin:Value=serde_json::from_slice(&archives.read(&data.origin.sha256).unwrap()).unwrap();
    let proof_sha=origin["qualification"]["qualification_original"]["sha256"].as_str().unwrap();
    let proof=archives.read(proof_sha).unwrap();
    assert_eq!(digest(&proof),proof_sha);
    assert!(proof.len()>1024*1024);
    let mut value=paid::decode_qualification_original_v1(&proof).unwrap();
    assert_eq!(lab_core::canonical_record_bytes(&value).unwrap_err().to_string(),lab_core::LabError::Invalid("string encoding failed".into()).to_string());
    assert!(lab_core::decode_record_json(&proof).is_err());
    assert_eq!(STANDARD.decode(value["initial_request"]["base64"].as_str().unwrap()).unwrap(),raw);
    assert!(!bytes.contains(&value["initial_request"]["base64"].as_str().unwrap()[..128]));
    verify_request_boundaries(&value,&doc,&raw);
    value["initial_request"]["sha256"]=json!("0".repeat(64));
    assert!(crate::fable_policy::verify_original(&paid::qualification_original_bytes_v1(&value).unwrap(),&doc).is_err());
    eprintln!("Native U1 enrollment committed once and replayed after reopening SQLite and private archives. Original bytes {}",proof.len());
}
