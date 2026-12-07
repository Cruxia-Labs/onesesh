//! Generated paid-session custody exercised through ordinary Store APIs.
//! This never calls a provider or executes the inert installed interpreter.
use super::*;
use crate::existing_host::staged_seed_fixture::ProvenanceSeed;
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};
const AGENT: &str = "paid-agent";
const CONTEXT: &str = "paid-context";
const INVESTIGATION: &str = "paid-investigation";
const RESERVE: u64 = 11_028_160_000;
#[path = "registered_fable_enrollment_tests.rs"]
mod registered_fable;
fn cmd(seed: &ProvenanceSeed, id: &str, kind: &str, payload: Value, absent: Vec<String>) -> Envelope {
    let mut c = seed.command(id, kind, payload, absent);
    // Selecting the Tiny policy is explicit, not implied by a composite activation.
    c.preconditions.retain(|k, _| !k.starts_with("existing_host_staged_policy_current:"));
    c
}
fn ordinary(seed: &mut ProvenanceSeed, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = cmd(seed, id, kind, payload, keys.iter().map(|s|(*s).into()).collect());
    seed.seed.store.execute(&c).unwrap();
}
fn science(seed: &mut ProvenanceSeed, id: &str, kind: &str, payload: Value, keys: Vec<String>) {
    let c=cmd(seed,id,kind,payload,keys);
    let crate::scientific::ScientificAdmission::Pending(s)=seed.seed.store.scientific_admission(&c).unwrap() else {panic!("new science")};
    let proof=s.verify().unwrap();seed.seed.store.execute_scientific(proof).unwrap();
}
fn grant(seed:&mut ProvenanceSeed,id:&str,sha:&str) {
    science(seed,&format!("grant-{id}"),"science.grant",json!({"grant_id":id,"investigation_id":INVESTIGATION,"artifact_sha256":sha,"active":true}),vec![format!("scientific_grant:{id}")]);
}
fn retained(seed:&ProvenanceSeed,v:&Value)->String {seed.seed.store.artifacts().put(&record(v).unwrap()).unwrap().sha256}
fn investigator(seed:&mut ProvenanceSeed,c:&Envelope)->crate::Receipt {
    let crate::investigator::InvestigatorAdmission::Pending(s)=seed.seed.store.investigator_admission(c).unwrap() else {panic!("new investigator")};
    let p=s.verify().unwrap();seed.seed.store.execute_investigator(p).unwrap()
}
fn tool(seed:&mut ProvenanceSeed,c:&Envelope)->crate::Receipt {
    let crate::investigator_tools::ToolAdmission::Pending(s)=seed.seed.store.investigator_tools_admission(c).unwrap() else {panic!("new tool")};
    let p=s.verify().unwrap();seed.seed.store.execute_investigator_tools(p).unwrap()
}
fn execution(seed:&mut ProvenanceSeed,c:&Envelope)->crate::Receipt {seed.execute_prepared(c).unwrap_or_else(|error| panic!("paid fixture command {} ({}): {error:?}", c.command_id, c.command_type))}
pub(super) struct Prepared {pub request:String,pub plan:String,pub instrument:String}
/// Record complete inherited source coverage through the ordinary producer.
/// The generated source remains financially unsupported; paid authority is
/// separately established by the installed issuer/session enrollment.
fn enroll_retained_exposure(seed: &mut ProvenanceSeed) {
    use lab_core::exposure as x;
    use std::os::unix::fs::PermissionsExt;
    let preserved = seed.imported_preservation_snapshot();
    let placeholder = "0".repeat(64);
    let current = format!("inherited_exposure_current:{}", seed.seed.handoff.handoff_id);
    assert!(seed.seed.store.entity(&current).unwrap().is_none());
    let mut command = cmd(seed, "paid-generated-exposure", "authority.exposure_record",
        json!({"mapping_sha256":placeholder}),
        vec![current.clone(), format!("inherited_exposure:{placeholder}")]);
    let bindings = x::capture(&command, &crate::SqlReader(&seed.seed.store.connection)).unwrap();
    let source = x::source_inventory(&bindings).unwrap();
    assert_eq!(source.executions.len(), 1, "selected generated nonzero source");
    assert_eq!(source.executions[0].original_effective_hold_nano_usd.get(), 250);
    assert_eq!(source.executions[0].original_settled_debit_nano_usd.get(), 0);
    let source_sha = x::digest(&source).unwrap();
    let executions: Vec<_> = source.executions.iter().map(|e| e.execution_id.clone()).collect();
    let members: Vec<_> = source.executions.iter().flat_map(|e| e.attempts.iter().map(|a|
        json!({"execution_id":e.execution_id,"attempt_id":a.attempt_id}))).collect();
    assert_eq!(members.len(), 1);
    let mapping = record(&json!({"schema_version":1,"profile":"inherited_exposure_mapping_v1",
        "handoff_id":seed.seed.handoff.handoff_id,"source_inventory_sha256":source_sha,
        "groups":[{"group_id":"generated-imported-portfolio","execution_ids":executions,
        "members":members,"fact_sha256":null}]})).unwrap();
    let digest = sagrada_lab::sha256(&mapping);
    command.preconditions.remove(&format!("inherited_exposure:{placeholder}"));
    command.preconditions.insert(format!("inherited_exposure:{digest}"), 0);
    command.payload = json!({"mapping_sha256":digest});
    let directory = tempfile::tempdir().unwrap();
    let directory_path = directory.path().canonicalize().unwrap();
    let write = |name: &str, bytes: &[u8]| {
        let path = directory_path.join(name);
        std::fs::write(&path, bytes).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        json!({"path":path,"sha256":sagrada_lab::sha256(bytes)})
    };
    let document = write("mapping.json", &mapping);
    let configuration = record(&json!({"schema_version":1,"profile":x::PRODUCTION_PROFILE,
        "document":document,"facts":[]})).unwrap();
    write("config.json", &configuration);
    let verifier = crate::exposure::FixedExposureVerifier::load(&directory_path.join("config.json")).unwrap();
    let crate::exposure::ExposureAdmission::Pending(snapshot) = seed.seed.store.exposure_admission(&command).unwrap()
        else { panic!("new generated exposure admission") };
    let verified = snapshot.verify(&verifier).unwrap();
    let receipt = seed.seed.store.execute_exposure(verified).unwrap();
    assert_eq!(receipt.outcome["margin_increase_nano_usd"], "0");
    assert_eq!(seed.imported_preservation_snapshot(), preserved);
    let crate::exposure::ExposureAdmission::Retained(duplicate) = seed.seed.store.exposure_admission(&command).unwrap()
        else { panic!("retained exposure receipt") };
    assert_eq!(receipt, duplicate);
    assert_eq!(seed.seed.store.entity(&current).unwrap().unwrap().data["mapping_sha256"], digest);
    let recorded = seed.seed.store.entity(&format!("inherited_exposure:{digest}")).unwrap().unwrap();
    assert_eq!(recorded.data["producer_profile"], x::PRODUCTION_PROFILE);
    assert_eq!(recorded.data["groups"][0]["disposition"]["kind"], "unsupported");
    seed.seed.store.verify().unwrap();
}
pub(super) fn prepare(seed:&mut ProvenanceSeed,provider:&Value)->Prepared {
    enroll_retained_exposure(seed);
    let plan=retained(seed,&json!({"schema_version":1,"generated_custody_fixture":true,"scientific_validity_established":false}));
    for(id,kind,payload,keys)in[
        ("paid-session","session.create",json!({"session_id":"paid-session"}),vec!["session:paid-session"]),
        ("paid-investigation","investigation.create",json!({"session_id":"paid-session","investigation_id":INVESTIGATION,"question":"Generated installed issuer ownership and continuation; no provider call"}),vec!["investigation:paid-investigation"]),
        ("paid-message","message.append",json!({"session_id":"paid-session","message_id":"paid-message","content":"Read the admitted generated evidence and retain all limitations."}),vec!["message:paid-message"]),
        ("paid-plan","plan.accept",json!({"investigation_id":INVESTIGATION,"plan_sha256":plan}),vec![]),
        ("paid-mode","investigation.mode",json!({"investigation_id":INVESTIGATION,"mode":"execution"}),vec![]),
    ] {ordinary(seed,id,kind,payload,&keys);}
    let history=seed.seed.store.artifacts().put(include_bytes!("../../../sagrada-lab/fixtures/empty-history.json")).unwrap().sha256;
    science(seed,"paid-genesis","science.initialize",json!({"investigation_id":INVESTIGATION,"history_sha256":history}),vec![format!("scientific_head:{INVESTIGATION}")]);
    let source=seed.seed.store.artifacts().put(b"Generated paid custody source; no actual model evidence.").unwrap().sha256;grant(seed,"paid-source",&source);
    let c=cmd(seed,"paid-context","context.retain",json!({"context_id":CONTEXT,"investigation_id":INVESTIGATION,"message_ids":["paid-message"],"inventory_grant_ids":["paid-source"],"include_scientific_head":true,"route":"anthropic_direct","max_output_tokens":512,"max_source_bytes":1048576,"ordered_ids":["scientific_head","grant:paid-source"],"pinned_ids":[],"excluded_ids":[],"tool_policy":{"schema_version":4,"profile":lab_core::investigator_tools::prediction::PROFILE,"evidence_grant_ids":["paid-source"],"executions":[],"max_result_bytes":1048576}}),vec![format!("research_context:{CONTEXT}")]);
    let crate::context::ContextAdmission::Pending(s)=seed.seed.store.context_admission(&c).unwrap() else{panic!("new context")};
    let p=s.compile().unwrap();seed.seed.store.execute_context(p).unwrap();
    let request=seed.seed.store.entity(&format!("research_context:{CONTEXT}")).unwrap().unwrap().data["request_sha256"].as_str().unwrap().to_owned();
    let instrument=retained(seed,&json!({"schema_version":2,"profile":"investigator_provider_bridge_v1","route":"anthropic_direct","model":"claude-fable-5-1","continuation_format":"anthropic_messages_v1","transport_profile":"live_http_once_v1","adapter_release_sha256":provider["release"]["release_sha256"],"account_reference":provider["credentials"]["anthropic_direct"]["account_reference"],"timeout_seconds":60}));
    grant(seed,"paid-instrument",&instrument);grant(seed,"paid-request",&request);
    let c=cmd(seed,"paid-open","investigator.open",json!({"investigator_id":AGENT,"context_id":CONTEXT,"allowance":4}),vec![format!("investigator_session:{AGENT}")]);investigator(seed,&c);
    Prepared{request,plan,instrument}
}
fn report(i:&crate::provider::ProviderInvocation,turn:usize)->crate::provider::ProviderReport {
    let id=format!("generated-call-{turn}");
    let continuation=serde_json::to_vec(&json!({"role":"assistant","content":[{"type":"tool_use","id":id,"name":"evidence_lookup","input":{"grant_id":"paid-source"}}]})).unwrap();
    let raw=serde_json::to_vec(&json!({"generated":true,"turn":turn,"provider_called":false})).unwrap();
    let instrument=i.instrument.as_ref().unwrap();
    crate::provider::ProviderReport{transport:crate::provider::TransportAcknowledgement{status:200,headers:BTreeMap::new(),body:raw.clone()},normalized_report:serde_json::to_vec(&json!({"schema_version":1,"request_sha256":sagrada_lab::sha256(&i.request_bytes),"response_sha256":sagrada_lab::sha256(&raw),"response_status":200,"route":"anthropic_direct","requested_model":"claude-fable-5-1","returned_model":"claude-fable-5-1","provider_request_id":format!("generated-{turn}"),"finish_reason":"tool_use","outcome":"completed","text":"","tool_calls":[{"id":id,"name":"evidence_lookup","arguments":{"grant_id":"paid-source"}}],"usage":{},"error_code":null,"continuation_sha256":sagrada_lab::sha256(&continuation)})).unwrap(),private_continuation:Some(continuation),adapter_release_sha256:instrument.adapter_release_sha256.clone(),transport_profile:instrument.transport_profile.clone(),account_reference:instrument.account_reference.clone()}
}
/// The caller installs exact declared session bytes through the existing root
/// exchange, then this function obtains every opaque capability normally.
pub(super) fn run(seed:&mut ProvenanceSeed,prepared:Prepared,doc:&lab_core::reserved_paid::EnrollmentDocument,provider_path:&Path,verifier:&crate::activation::FixedOperationalVerifier,token:&[u8],mut announce:impl FnMut(&Envelope)) {
    let before=seed.seed.store.info().unwrap();
    let mut wrong=doc.clone();
    let lab_core::reserved_paid::Selection::SessionProvider{investigator_id,..}=&mut wrong.selection else{panic!("session selection")};*investigator_id="not-the-owner".into();
    assert!(seed.seed.store.capture_fable_cost_qualification_for(&wrong).is_err());
    assert_eq!(seed.seed.store.info().unwrap(),before);
    let loaded=crate::provider_release::LoadedRelease::load(provider_path).unwrap();
    let captured=seed.seed.store.capture_fable_cost_qualification_for(doc).unwrap();
    let qualified=crate::fable_policy::qualify_captured(doc,captured,&loaded).unwrap();
    let enrollment=retained(seed,&serde_json::to_value(doc).unwrap());
    let keys=vec![format!("reserved_paid_enrollment:{enrollment}"),format!("reserved_paid_revocation:{enrollment}"),format!("reserved_paid_usage:{enrollment}")];
    let c=cmd(seed,"paid-enroll","reserved_paid.enroll",json!({"enrollment_sha256":enrollment}),keys);
    let crate::reserved_paid::Admission::Pending(s)=seed.seed.store.reserved_paid_admission(&c).unwrap() else{panic!("new paid enrollment")};
    let p=s.verify_enrollment(&qualified).unwrap();let receipt=seed.seed.store.execute_reserved_paid(p).unwrap();
    let crate::reserved_paid::Admission::Retained(duplicate)=seed.seed.store.reserved_paid_admission(&c).unwrap() else{panic!("retained paid enrollment")};assert_eq!(receipt,duplicate);
    // Ordinary publication charges TWO copies and TWO names. Preserve the
    // entire old31MiB/4096-name preparation provision in addition to new tools.
    let status=seed.seed.store.canonical_storage_status().unwrap();
    for (root,bytes,names) in [(&status.provider_private,(1048u64+31)*1024*1024,1030u64+4096),(&status.artifacts,2u64*(512*65536+3*65536)+31*1024*1024+65536,1030u64+4096+16)] {
        assert!(root.plan.preparation_growth.maximum_payload_bytes.checked_sub(root.preparation_charged.maximum_payload_bytes).unwrap()>=bytes);
        assert!(root.plan.preparation_growth.maximum_files.checked_sub(root.preparation_charged.maximum_files).unwrap()>=names);
    }
    ordinary(seed,"paid-unpause","lab.pause",json!({"paused":false}),&[]);
    let sender=doc.sender_config_sha256.clone();let mut request=prepared.request;let mut previous:Option<String>=None;
    let imported_before=seed.imported_preservation_snapshot();
    for turn in 0..4 {
        let scope=format!("paid-scope-{turn}");let e=format!("paid-execution-{turn}");let a=format!("paid-attempt-{turn}");let collection=format!("paid-collection-{turn}");let spec_grant=format!("paid-spec-{turn}");
        let spec_body=json!({"schema_version":1,"kind":"investigator_provider_v1","route":"anthropic_direct","model":"claude-fable-5-1","continuation_format":"anthropic_messages_v1","request_sha256":request});assert!(record(&spec_body).unwrap().len()<=4096);let spec=retained(seed,&spec_body);grant(seed,&spec_grant,&spec);
        let mut grants=vec![spec_grant.clone(),"paid-instrument".into(),"paid-source".into()];if turn==0{grants.push("paid-request".into());}
        let scope_body=json!({"schema_version":1,"investigation_id":INVESTIGATION,"plan_sha256":prepared.plan,"budget_id":doc.budget_id,"entries":[{"specification_sha256":spec,"instrument_sha256":prepared.instrument,"request_sha256":request,"resource_class":"investigator","maximum_reservation_nano_usd":RESERVE,"grant_ids":grants}]});assert!(record(&scope_body).unwrap().len()<=4096);let scope_sha=retained(seed,&scope_body);
        let c=cmd(seed,&format!("admit-{scope}"),"execution.scope_admit",json!({"scope_id":scope,"investigation_id":INVESTIGATION,"scope_sha256":scope_sha}),vec![format!("execution_scope:{scope}"),format!("operational_scope:{scope}"),format!("reserved_paid_scope:{scope}"),format!("reserved_paid_revocation:{enrollment}")]);execution(seed,&c);
        let marker=lab_core::reserved_paid::owned_request_allocation_key(doc,&request).unwrap().unwrap();
        let issuer=lab_core::reserved_paid::issuer_usage_key(doc).unwrap().unwrap();
        let absent=vec![format!("execution:{e}"),format!("attempt:{a}"),format!("operational_execution:{e}"),format!("reserved_paid_usage:{enrollment}"),format!("reserved_paid_revocation:{enrollment}"),marker.clone(),issuer.clone()];
        let c=cmd(seed,&format!("submit-{e}"),"execution.submit",json!({"execution_id":e,"attempt_id":a,"scope_id":scope,"specification_sha256":spec,"instrument_sha256":prepared.instrument,"request_sha256":request,"resource_class":"investigator","reservation_nano_usd":RESERVE,"replication_of":null}),absent);let submitted=execution(seed,&c);
        assert_eq!(seed.execute_prepared(&c).unwrap(),submitted);
        // A different command/execution cannot reserve the same unbound turn twice.
        let failed=seed.seed.store.info().unwrap();let financial=seed.seed.store.entity(&format!("budget:{}",doc.budget_id)).unwrap();
        let mut duplicate=cmd(seed,&format!("duplicate-{e}"),"execution.submit",c.payload.clone(),vec![format!("execution:duplicate-{e}"),format!("attempt:duplicate-{a}"),format!("operational_execution:duplicate-{e}"),format!("reserved_paid_revocation:{enrollment}")]);duplicate.payload["execution_id"]=json!(format!("duplicate-{e}"));duplicate.payload["attempt_id"]=json!(format!("duplicate-{a}"));duplicate.payload["replication_of"]=json!(e);
        assert!(seed.execute_prepared(&duplicate).is_err());assert_eq!(seed.seed.store.info().unwrap(),failed);assert_eq!(seed.seed.store.entity(&format!("budget:{}",doc.budget_id)).unwrap(),financial);
        let mut payload=json!({"investigator_id":AGENT,"execution_id":e,"attempt_id":a});if let Some(p)=&previous{payload["prepared_turn_id"]=json!(p);}
        let c=cmd(seed,&format!("bind-{e}"),"investigator.bind_request",payload,vec![format!("investigator_request:{e}")]);investigator(seed,&c);
        let storage=seed.seed.store.prepare_provider_storage(&format!("storage-{e}"),&[e.clone()]).unwrap();seed.seed.store.execute_provider_storage(storage).unwrap();
        let c=cmd(seed,&format!("claim-{a}"),"attempt.claim",json!({"attempt_id":a,"worker_id":"paid-worker"}),vec!["worker:paid-worker".into(),"resource_capacity:investigator".into(),format!("reserved_paid_revocation:{enrollment}")]);execution(seed,&c);
        let c=cmd(seed,&format!("consume-{a}"),"attempt.consume_start",json!({"attempt_id":a,"worker_id":"paid-worker"}),vec!["resource_capacity:investigator".into(),format!("reserved_paid_revocation:{enrollment}")]);announce(&c);
        let crate::execution::ExecutionAdmission::Pending(s)=seed.seed.store.execution_admission(&c).unwrap() else{panic!("new consume")};
        let p=s.verify().unwrap().qualify_operational_start(verifier,&sender).unwrap();
        let crate::execution::StartAdmission::Fresh{permit,..}=seed.seed.store.consume_start(p).unwrap() else{panic!("fresh permit")};
        let completion=permit.invoke_provider_bound(&sender,|i|{assert!(i.provider_guard.is_some());assert!(i.check_admitted_credential(Some(b"wrong-generated-token")).is_err());i.check_admitted_credential(Some(token))?;Ok(report(&i,turn))}).unwrap();
        let c=cmd(seed,&format!("collect-{a}"),"attempt.collect_provider",json!({"attempt_id":a,"collection_id":collection}),vec![format!("provider_collection:{collection}")]);
        let crate::provider::ProviderCollectionAdmission::Pending(s)=seed.seed.store.provider_collection_admission(&c,completion).unwrap() else{panic!("new collection")};let p=s.publish().unwrap();seed.seed.store.execute_provider(p).unwrap();
        assert_eq!(seed.seed.store.entity(&format!("investigator_session:{AGENT}")).unwrap().unwrap().data["consumed_responses"],turn+1);
        if turn<3 {
            let batch=lab_core::investigator_tools::batch_id(&collection);let result=lab_core::investigator_tools::result_id(&batch,0);let next=format!("paid-turn-{}",turn+1);
            let c=cmd(seed,&format!("open-{batch}"),"investigator.tools_open",json!({"investigator_id":AGENT,"source_collection_id":collection}),vec![format!("investigator_tool_batch:{batch}")]);tool(seed,&c);
            let c=cmd(seed,&format!("resolve-{result}"),"investigator.tool_resolve",json!({"batch_id":batch,"call_index":0}),vec![format!("investigator_tool_result:{result}")]);tool(seed,&c);
            let c=cmd(seed,&format!("prepare-{next}"),"investigator.prepare_next",json!({"investigator_id":AGENT,"batch_id":batch,"prepared_turn_id":next}),vec![format!("investigator_prepared_turn:{next}")]);let retained=tool(seed,&c);request=retained.outcome["request_sha256"].as_str().unwrap().into();assert!(seed.seed.store.require_public_artifact(&request).is_err());previous=Some(next);
        }
        assert_eq!(seed.seed.store.entity(&issuer).unwrap().unwrap().data["allocated_nano_usd"],json!(((turn as u64+1)*RESERVE).to_string()));
    }
    let canonical=seed.seed.store.canonical_storage_status().unwrap();
    let usage=seed.seed.store.entity(&lab_core::provider_storage::usage_key(&canonical.provider_private.stable_identity_sha256)).unwrap().unwrap();
    assert_eq!(usage.data["allocations"],4);
    assert_eq!(usage.data["reserved"]["maximum_payload_bytes"],537919488u64);
    assert_eq!(usage.data["reserved"]["maximum_files"],48);
    let after=seed.imported_preservation_snapshot();assert_eq!(after["inherited_rows"],imported_before["inherited_rows"]);
    assert_eq!(after["budget_totals"]["reserved_nano_usd"],json!((250+4*RESERVE).to_string()));
    ordinary(seed,"paid-pause","lab.pause",json!({"paused":true}),&[]);
    seed.seed.store.verify().unwrap();
    println!("INSTALLED_PAID_SESSION_FOUR_TURNS_COMPLETE; ACTUAL_START_GUARD; GENERATED_INERT_CALLBACK; NO_PROVIDER_CALL; HOLDS_RETAINED");
}

#[test]
#[ignore = "requires explicit generated paid source; no root, daemon, mount or provider"]
fn retained_exposure_setup_records_complete_unsupported_source_before_paid_session() {
    use crate::existing_host::staged_seed_fixture::SourceFixtureBytes;
    let root = std::path::PathBuf::from(std::env::var_os("ONESESH_GENERATED_OBLIGATION_SEED").expect("explicit generated source"));
    let read = |name: &str| std::fs::read(root.join(name)).unwrap();
    let mut seed = ProvenanceSeed::at_from("01234567-89ab-cdef-0123-456789abcdef", None,
        Some(SourceFixtureBytes { original: read("original.sqlite3"), exported: read("logical.sqlite3"), audit: read("audit.json"), manifest: read("manifest.json") }));
    let before = seed.imported_preservation_snapshot();
    enroll_retained_exposure(&mut seed);
    let reader = crate::SqlReader(&seed.seed.store.connection);
    let (_, _, current) = lab_core::exposure::current(&reader).unwrap().expect("ordinary exposure admission committed");
    assert_eq!(current.producer_profile, lab_core::exposure::PRODUCTION_PROFILE);
    assert_eq!(current.source.executions.len(), 1);
    assert_eq!(current.source.executions[0].original_effective_hold_nano_usd.get(), 250);
    assert_eq!(seed.imported_preservation_snapshot(), before);
    seed.reopen_and_verify();
}
