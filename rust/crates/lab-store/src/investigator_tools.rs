//! Verified owned read tools. All body construction occurs outside the writer;
//! final commits recheck the exact owner and current source permissions.
mod matched_reports;
mod study_results;
use crate::{read_info, request_hash, storage, Receipt, SqlReader, Store};
use crate::execution::{capture_collected_tiny_archive_inputs, TinyArchiveInputs};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    execution, investigator, investigator_tools as core, provider, science, Entity, Envelope,
    LabError, StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

pub enum ToolAdmission {
    Retained(Receipt),
    Pending(ToolSnapshot),
}
pub struct ToolSnapshot {
    command: Envelope,
    generation: String,
    artifacts: ArtifactStore,
    private: ArtifactStore,
    captured: core::Captured,
    archive_inputs: TinyArchiveInputs,
    matched_inputs: Vec<matched_reports::Inputs>,
}
pub struct VerifiedToolCommand {
    command: Envelope,
    generation: String,
    artifact_root: PathBuf,
    private_root: PathBuf,
    evidence: core::Evidence,
}
fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn check(ok: bool, s: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(s))
    }
}
fn parse<T: serde::de::DeserializeOwned>(e: &Entity) -> Result<T, LabError> {
    serde_json::from_value(e.data.clone()).map_err(storage)
}
fn owned_collection(captured: &core::Captured) -> Result<&Entity, LabError> {
    captured
        .entities
        .iter()
        .find(|e| e.kind == "local_collection" || e.kind == "remote_tiny_collection")
        .ok_or_else(|| invalid("verified owned numerical collection missing"))
}
fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, LabError> {
    serde_json::to_vec(value).map_err(storage)
}
fn hash(bytes: &[u8]) -> String {
    sagrada_lab::sha256(bytes)
}
fn grants(c: &core::Captured) -> Result<Vec<science::GrantBinding>, LabError> {
    c.entities
        .iter()
        .filter(|e| e.kind == "scientific_grant")
        .map(|e| {
            let g: science::GrantData = parse(e)?;
            Ok(science::GrantBinding {
                grant_id: g.grant_id,
                artifact_sha256: g.artifact_sha256,
                version: e.version,
            })
        })
        .collect()
}
fn retain(
    store: &ArtifactStore,
    bytes: &[u8],
    publish: bool,
) -> Result<lab_artifacts::ArtifactRef, LabError> {
    if publish {
        return store.put(bytes).map_err(storage);
    }
    let sha = hash(bytes);
    let retained = store.read(&sha).map_err(storage)?;
    check(retained == bytes, "replayed tool artifact bytes differ")?;
    Ok(lab_artifacts::ArtifactRef {
        sha256: sha,
        bytes: bytes.len() as u64,
    })
}
pub(crate) fn collection_object(
    c: &provider::CollectionData,
    slot: &str,
    private: &ArtifactStore,
) -> Result<Vec<u8>, LabError> {
    let object = c
        .binding
        .artifacts
        .iter()
        .find(|o| o.slot == slot)
        .ok_or_else(|| invalid("provider private evidence slot missing"))?;
    let bytes = private.read(&object.artifact_sha256).map_err(storage)?;
    check(
        bytes.len() as u64 == object.size_bytes,
        "provider evidence size differs",
    )?;
    Ok(bytes)
}
fn owned_request(
    owner: &investigator::InvestigatorSessionData,
    public: &ArtifactStore,
    private: &ArtifactStore,
) -> Result<Vec<u8>, LabError> {
    let bytes = (if owner.request_turn_index == 0 {
        public
    } else {
        private
    })
    .read(&owner.request_sha256)
    .map_err(storage)?;
    check(
        bytes.len() as u64 == owner.request_bytes,
        "owned request length differs",
    )?;
    Ok(bytes)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceArgs {
    grant_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExperimentArgs {
    execution_id: String,
    attempt_id: String,
    collection_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubmitArgs {
    permit_id: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RecordArgs {
    record_id: String,
}
fn action(name: &str, args: &Value, policy: &core::ToolPolicy) -> core::ToolAction {
    match name {
        "submit_forecast" if core::study::validate_arguments(name, args, policy) => return core::ToolAction::SubmitStudyForecast,
        "record_notebook" if core::study::validate_arguments(name, args, policy) => return core::ToolAction::RecordStudyNotebook,
        "record_prediction" => {
            if let Some(prediction) = core::prediction::offered(policy, args) {
                return core::ToolAction::RecordPrediction { prediction };
            }
        }
        "scientific_record" => {
            if let Ok(p) = serde_json::from_value::<RecordArgs>(args.clone()) {
                if matches!(policy.schema_version, 3 | 4)
                    && lab_core::validate_id(&p.record_id).is_ok()
                    && policy.record_ids.contains(&p.record_id)
                {
                    return core::ToolAction::ScientificRecord {
                        record_id: p.record_id,
                    };
                }
            }
        }
        "evidence_lookup" => {
            if let Ok(p) = serde_json::from_value::<EvidenceArgs>(args.clone()) {
                if lab_core::validate_id(&p.grant_id).is_ok()
                    && policy.evidence_grant_ids.contains(&p.grant_id)
                {
                    return core::ToolAction::Evidence {
                        grant_id: p.grant_id,
                    };
                }
            }
        }
        "experiment_result" => {
            if let Ok(p) = serde_json::from_value::<ExperimentArgs>(args.clone()) {
                if [&p.execution_id, &p.attempt_id, &p.collection_id]
                    .iter()
                    .all(|id| lab_core::validate_id(id).is_ok())
                    && policy
                        .executions
                        .iter()
                        .any(|e| e.execution_id == p.execution_id)
                {
                    return core::ToolAction::Experiment {
                        execution_id: p.execution_id,
                        attempt_id: p.attempt_id,
                        collection_id: p.collection_id,
                    };
                }
            }
        }
        "submit_experiment" => {
            if let Ok(p) = serde_json::from_value::<SubmitArgs>(args.clone()) {
                if lab_core::validate_id(&p.permit_id).is_ok()
                    && matches!(policy.schema_version, 2 | 3 | 4)
                    && policy.experiment_permit_ids.contains(&p.permit_id)
                {
                    return core::ToolAction::SubmitExperiment {
                        permit_id: p.permit_id,
                    };
                }
            }
        }
        _ => {}
    }
    core::ToolAction::Refused
}
// Called only after the original assistant continuation, report, catalog, and owned
// request have been checked together. A missing optional proposal leaves the reply intact.
fn director_topic(
    owner: &investigator::InvestigatorSessionData,
    collection: &provider::CollectionData,
    context: &lab_core::context::ResearchContextData,
    request: &Value,
    report: &Value,
    args: &Value,
) -> Option<core::director::Observation> {
    let proposal = core::director::proposal(args)?;
    let visible = report["text"].as_str()?;
    if owner.request_turn_index != 0 || visible.trim().is_empty()
        || context.request_sha256 != owner.request_sha256
        || context.manifest_sha256 != owner.context_manifest_sha256
        || context.policy.context_id != owner.context_id
        || context.bindings.human_session_id != owner.human_session_id
        || context.bindings.investigation_id != owner.investigation_id
        || !core::director::selected(context.policy.tool_policy.as_ref()?) {
        return None;
    }
    let messages = request["messages"].as_array()?;
    let (system, user) = match (owner.route.as_str(), messages.as_slice()) {
        ("anthropic_direct", [user]) => (request["system"].as_str()?, user),
        ("openrouter_inferencenet", [system, user]) if system["role"] == "system" =>
            (system["content"].as_str()?, user),
        _ => return None,
    };
    if system != lab_context::DIRECTOR_TOPIC_INSTRUCTION || user["role"] != "user" { return None; }
    let body: Value = serde_json::from_str(user["content"].as_str()?).ok()?;
    let index = context.bindings.messages.iter().position(|m| m.message_id == proposal.message_id)?;
    let source = &context.bindings.messages[index];
    let occurrence = body["owner_messages"].get(index)?;
    let text = occurrence["text"].as_str()?;
    if occurrence["message_id"] != source.message_id || text.len() as u64 != source.source_bytes
        || hash(text.as_bytes()) != source.sha256 || source.version != 1 { return None; }
    Some(core::director::Observation {
        label: proposal.label, source: source.clone(), human_session_id: owner.human_session_id.clone(),
        investigation_id: owner.investigation_id.clone(), context_id: owner.context_id.clone(),
        manifest_sha256: context.manifest_sha256.clone(), route: owner.route.clone(), model: owner.model.clone(),
        attempt_id: collection.binding.attempt_id.clone(), visible_text_sha256: hash(visible.as_bytes()),
        visible_text_bytes: visible.len() as u64,
    })
}
fn open(
    captured: core::Captured,
    public: &ArtifactStore,
    private: &ArtifactStore,
) -> Result<core::Evidence, LabError> {
    let owner: investigator::InvestigatorSessionData =
        parse(captured.get("investigator_session")?)?;
    let policy = captured
        .source_policy
        .clone()
        .ok_or_else(|| invalid("tool catalog absent"))?;
    let collection: provider::CollectionData = parse(captured.get("provider_collection")?)?;
    let report = collection_object(&collection, "normalized_report", private)?;
    let continuation = collection_object(&collection, "continuation", private)?;
    let request = owned_request(&owner, public, private)?;
    lab_context::continuation::validate_offered(&lab_context::continuation::ComposeInput {
        route: owner.route.clone(),
        request_bytes: request.clone(),
        normalized_report: report.clone(),
        private_continuation: continuation.clone(),
        policy: policy.clone(),
        results: vec![],
    })
    .map_err(storage)?;
    let request_view: Value = serde_json::from_slice(&request).map_err(storage)?;
    let catalog = lab_context::continuation::catalog(&policy, &owner.route).map_err(storage)?;
    check(
        request_view.get("tools") == Some(&catalog),
        "owned request did not advertise exact tool catalog",
    )?;
    let report_view: Value = serde_json::from_slice(&report).map_err(storage)?;
    check(
        report_view.get("request_sha256").and_then(Value::as_str)
            == Some(owner.request_sha256.as_str())
            && report_view.get("outcome").and_then(Value::as_str) == Some("completed"),
        "tool response request/outcome differs",
    )?;
    let source = report_view
        .get("tool_calls")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("normalized tool calls missing"))?;
    check(
        !source.is_empty() && source.len() <= 128,
        "owned tool batch bounds",
    )?;
    let mut calls = Vec::new();
    let mut ids = BTreeSet::new();
    for call in source {
        let id = call
            .get("id")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("tool call ID missing"))?;
        let name = call
            .get("name")
            .and_then(Value::as_str)
            .ok_or_else(|| invalid("tool name missing"))?;
        let args = call
            .get("arguments")
            .ok_or_else(|| invalid("tool arguments missing"))?;
        check(
            !id.is_empty() && id.len() <= 200 && name.len() <= 200 && ids.insert(id),
            "tool call identifiers invalid",
        )?;
        let director = core::director::selected(&policy) && name == core::director::TOOL;
        let actual_action = if director && source.len() == 1 {
            let context = parse(captured.get("research_context")?)?;
            director_topic(&owner, &collection, &context, &request_view, &report_view, args)
                .map(|observation| core::ToolAction::ProposeMessageTopic { observation })
                .unwrap_or(core::ToolAction::Refused)
        } else {
            action(name, args, &policy)
        };
        calls.push(core::ToolCall {
            call_id: id.into(),
            name: if director || matches!(
                name,
                "evidence_lookup" | "experiment_result" | "submit_experiment" | "scientific_record"
            ) || (policy.schema_version == 4 && name == "record_prediction") || (core::study::validate_policy(&policy) && matches!(name, "submit_forecast" | "record_notebook")) {
                name.into()
            } else {
                "unsupported_tool".into()
            },
            arguments_sha256: hash(&encode(args)?),
            action: actual_action,
        });
    }
    let batch = core::BatchData {
        schema_version: 1,
        batch_id: core::batch_id(&collection.collection_id),
        investigator_id: owner.investigator_id,
        source_collection_id: collection.collection_id,
        source_execution_id: collection.binding.execution_id,
        source_request_sha256: owner.request_sha256,
        source_normalized_sha256: hash(&report),
        source_continuation_sha256: hash(&continuation),
        turn_index: owner.request_turn_index,
        policy,
        calls,
        live_qualified: false,
    };
    Ok(core::Evidence::Open { captured, batch })
}
fn content(bytes: &[u8]) -> Value {
    match std::str::from_utf8(bytes) {
        Ok(s) => json!({"encoding":"utf8","content":s}),
        Err(_) => {
            let mut encoded = String::with_capacity(bytes.len() * 2);
            for byte in bytes {
                use std::fmt::Write;
                let _ = write!(&mut encoded, "{byte:02x}");
            }
            json!({"encoding":"hex","content":encoded})
        }
    }
}
pub(crate) fn output_policy(slot: &str, operation: &str) -> bool {
    match operation {
        "initialize" | "train" | "fork" => {
            matches!(
                slot,
                "training" | "binding" | "manifest" | "manifest_hash" | "local_checker"
            ) || slot
                .strip_prefix("load_receipt_")
                .is_some_and(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        }
        "evaluate" => matches!(
            slot,
            "evaluation" | "predictions" | "manifest" | "manifest_hash" | "local_checker"
        ),
        _ => false,
    }
}
fn verify_tiny_output_provenance(
    public: &ArtifactStore,
    execution: &execution::ExecutionData,
    local: &execution::LocalCollectionData,
    instrument: &lab_core::tiny::TinyInstrument,
    request: &lab_core::tiny::RequestInfo,
    captured: &core::Captured,
    archive_inputs: &TinyArchiveInputs,
) -> Result<(), LabError> {
    let collection = owned_collection(captured)?;
    let remote = collection.kind == "remote_tiny_collection";
    let prospective_request = lab_core::evaluation::prospective::EXTENSION.iter()
        .any(|key| request.parameters.get(key).is_some());
    if prospective_request || captured.prospective_evaluation.is_some()
        || lab_core::development_draw::qualified_release(&instrument.adapter_release_sha256)
    {
        let accepted = captured.prospective_evaluation.as_ref()
            .ok_or_else(|| invalid("prospective tool output requires an owned, accepted episode evaluation"))?;
        let expected = crate::evaluation::verify_contents(
            lab_core::evaluation::EvaluationRequest {
                evaluation_id: accepted.evaluation_id.clone(),
                collection_id: local.collection_id.clone(),
            },
            collection, captured.get("execution")?, public, archive_inputs, captured.start_policy.as_ref(),
        )?;
        check(prospective_request && request.operation == "evaluate" && accepted.schema_version == 2
            && lab_core::development_draw::qualified_release(&instrument.adapter_release_sha256)
            && accepted.prospective_draw.as_ref().is_some_and(|draw| draw.descriptor.purpose == "episode")
            && expected == *accepted, "original numerical evidence differs from accepted prospective result")?;
        return Ok(());
    }
    let mut outputs = BTreeMap::new();
    for output in &local.binding.outputs {
        let bytes = public.read(&output.artifact_sha256).map_err(storage)?;
        check(
            bytes.len() as u64 == output.size_bytes,
            "collected tiny output bytes differ",
        )?;
        outputs.insert(output.slot.as_str(), bytes);
    }
    let get = |slot: &str| {
        outputs
            .get(slot)
            .ok_or_else(|| invalid("tiny provenance slot missing"))
    };
    let adapter = lab_core::decode_record_json(get("adapter_result")?)?;
    let receipt = lab_core::decode_record_json(
        &public
            .read(&local.binding.receipt_sha256)
            .map_err(storage)?,
    )?;
    check(
        adapter["schema_version"] == 1
            && adapter["kind"]
                == (if remote {
                    "tiny_remote_adapter_result_v1"
                } else {
                    "tiny_adapter_result_v1"
                })
            && adapter["outcome"] == "completed"
            && adapter["request_sha256"] == execution.request_sha256
            && adapter["release_sha256"] == instrument.adapter_release_sha256
            && adapter["model_accepted"] == false
            && adapter["scientific_validity_established"] == false
            && (if remote {
                adapter["external_cost_known"] == false
            } else {
                adapter["local_cost_nano_usd"] == 0
            }),
        "unqualified tiny adapter provenance",
    )?;
    for flag in [
        "child_started",
        "child_reaped",
        "checker_started",
        "checker_reaped",
        "output_manifest_verified",
    ] {
        check(
            adapter[flag] == true,
            "tiny process/checker completion unverified",
        )?;
    }
    let mut execution_binding = json!({"schema_version":1,"authority_generation":receipt["authority_generation"],
        "execution_id":local.binding.execution_id,"attempt_id":local.binding.attempt_id,"worker_id":local.binding.worker_id,
        "consumption_command_id":local.binding.consumption_command_id,"consumption_sequence":local.binding.consumption_sequence});
    if let Some(policy) = &captured.start_policy {
        execution_binding["operating_policy_sha256"] = json!(policy.policy_sha256);
    }
    check(
        adapter["execution_binding"] == execution_binding,
        "tiny adapter ownership differs",
    )?;
    let manifest: Value = serde_json::from_slice(get("manifest")?).map_err(storage)?;
    check(
        manifest["schema_version"] == 1
            && manifest["backend"] == "tiny_revision_v1"
            && manifest["complete"] == true
            && manifest["request_sha256"] == execution.request_sha256
            && manifest["operation"] == request.operation
            && adapter["manifest_sha256"] == hash(get("manifest")?),
        "tiny worker manifest differs",
    )?;
    let rows = adapter["artifacts"]
        .as_array()
        .ok_or_else(|| invalid("tiny adapter output inventory missing"))?;
    let mut covered = BTreeSet::new();
    for row in rows {
        let name = row["name"]
            .as_str()
            .ok_or_else(|| invalid("tiny output name missing"))?;
        let bytes = get(name)?;
        check(
            name != "adapter_result"
                && covered.insert(name)
                && row["sha256"] == hash(bytes)
                && row["size_bytes"] == bytes.len(),
            "tiny adapter output coverage differs",
        )?;
    }
    check(
        covered
            == outputs
                .keys()
                .filter(|k| **k != "adapter_result")
                .copied()
                .collect(),
        "tiny adapter output inventory incomplete",
    )?;
    let checker = lab_core::decode_record_json(get("local_checker")?)?;
    let expected_inputs: BTreeMap<_, _> = instrument
        .inputs
        .iter()
        .map(|v| (v.role.clone(), v.artifact_sha256.clone()))
        .collect();
    let expected_outputs: BTreeMap<_, _> = outputs
        .iter()
        .filter(|(k, _)| !matches!(**k, "manifest" | "local_checker" | "adapter_result"))
        .map(|(k, v)| (k.to_string(), hash(v)))
        .collect();
    let mut expected_checker = json!({"schema_version":1,"kind":"tiny_local_structure_v1","request_sha256":execution.request_sha256,
        "manifest_sha256":hash(get("manifest")?),"input_sha256":expected_inputs,"output_sha256":expected_outputs,
        "structural_load_verified":request.operation!="evaluate","evaluation_binding_verified":request.operation=="evaluate",
        "model_accepted":false,"scientific_validity_established":false});
    if request.operation == "evaluate" {
        expected_checker["schema_version"] = json!(2);
        expected_checker["kind"] = json!("tiny_local_development_metrics_v2");
        expected_checker["metrics_consistency_verified"] = json!(true);
    }
    check(
        checker == expected_checker,
        "tiny checker input/output closure differs",
    )?;
    // Evaluation data needs a positive development classification. A caller's
    // output grant cannot rename confirmation data into permitted evidence.
    if request.operation == "evaluate" {
        check(
            manifest["outputs"].as_array().is_some_and(|rows| {
                rows.iter()
                    .filter(|r| r["name"] == "evaluation" || r["name"] == "predictions")
                    .all(|r| r["visibility"] == "development")
            }),
            "confirmation evaluation cannot be disclosed",
        )?;
    }
    Ok(())
}

fn resolve(
    command: &Envelope,
    captured: core::Captured,
    public: &ArtifactStore,
    private: &ArtifactStore,
    archive_inputs: &TinyArchiveInputs,
    publish: bool,
) -> Result<core::Evidence, LabError> {
    let core::Command::Resolve(p) = core::request(command)? else {
        return Err(invalid("resolve command required"));
    };
    let batch: core::BatchData = parse(captured.get("investigator_tool_batch")?)?;
    let call = &batch.calls[p.call_index as usize];
    let all_grants = grants(&captured)?;
    let mut exposure = vec![];
    let mut inventory = vec![];
    let mut collection_id = None;
    let mut experiment_exposures = vec![];
    let mut record_exposures = vec![];
    let mut prediction_plan = None;
    let (status, result_content) = match &call.action {
        core::ToolAction::ProposeMessageTopic { observation } =>
            ("completed", json!({"schema":"director-message-topic/1","message_id":observation.source.message_id,
                "batch_id":batch.batch_id,"call_id":call.call_id,"arguments_sha256":call.arguments_sha256})),
        core::ToolAction::RecordPrediction { prediction } => {
            let execution: execution::ExecutionData = parse(captured.get("execution")?)?;
            let bytes = public.read(&execution.plan_sha256).map_err(storage)?;
            prediction_plan = Some(core::prediction::Plan::from_bytes(&bytes)?);
            ("completed", json!({"plan_sha256":execution.plan_sha256,"direction":prediction.direction,
                "recorded_before_named_submissions":true,"draw_allocated":false}))
        }
        core::ToolAction::ScientificRecord { record_id } => {
            let read = captured
                .record_read
                .as_ref()
                .ok_or_else(|| invalid("verified record read missing"))?;
            check(
                read.exposure.record_id == *record_id,
                "record result owner differs",
            )?;
            let record: lab_core::records::RecordData = parse(&read.record)?;
            let bytes = public.read(&record.document.sha256).map_err(storage)?;
            check(
                bytes.len() as u64 == record.document.size_bytes,
                "record document size differs",
            )?;
            let value = lab_core::decode_record_json(&bytes)?;
            let document: lab_core::records::RecordDocument =
                serde_json::from_value(value).map_err(storage)?;
            let canonical = lab_core::canonical_record_bytes(
                &serde_json::to_value(&document).map_err(storage)?,
            )?;
            check(
                canonical == bytes
                    && document.kind == record.kind
                    && document.sources == record.sources
                    && document.dependencies == record.dependencies
                    && document.revises == record.revises,
                "record document differs from accepted identity",
            )?;
            let text =
                String::from_utf8(bytes).map_err(|_| invalid("record document is not UTF-8"))?;
            exposure.push(record.document.sha256.clone());
            inventory.push(
                json!({"slot":"record_document","sha256":record.document.sha256,
                "size_bytes":record.document.size_bytes,"included":true,"omission_reason":null}),
            );
            record_exposures.push(read.exposure.clone());
            (
                "completed",
                json!({
                    "record":read.record,"document_json":text,"review_state":read.review_state,
                    "open_reviews":read.open_reviews,"as_of_retrieval":read.exposure,
                    "complete_record_document":true,"complete_open_review_metadata":true,
                    "supporting_corpus_included":false,"scientific_validity_established":false,
                    "limitations":lab_core::records::LIMITATIONS,
                    "review_snapshot_notice":"Open reviews are complete as of this retrieval. Later review changes do not rewrite these delivered bytes. Assessment reason, report and decision bodies and the supporting corpus are not included."
                }),
            )
        }
        core::ToolAction::SubmitStudyForecast | core::ToolAction::RecordStudyNotebook => {
            let kind=core::study::record_kind(&call.action).ok_or_else(||invalid("study record kind missing"))?;
            if captured.entities.iter().any(|e|e.kind==kind) {
                ("refused", json!({"reason":"study_record_already_committed"}))
            } else {
                ("completed", json!({"record_id":batch.investigator_id,"kind":kind,"arguments_sha256":call.arguments_sha256}))
            }
        }
        core::ToolAction::Refused => (
            "refused",
            json!({"reason":"unknown_tool_or_arguments_outside_scope"}),
        ),
        core::ToolAction::Evidence { grant_id } => {
            let grant = all_grants
                .iter()
                .find(|g| &g.grant_id == grant_id)
                .ok_or_else(|| invalid("tool grant missing"))?;
            let bytes = public.read(&grant.artifact_sha256).map_err(storage)?;
            exposure.push(grant.artifact_sha256.clone());
            inventory.push(
                json!({"sha256":grant.artifact_sha256,"size_bytes":bytes.len(),"included":true}),
            );
            (
                "completed",
                json!({"grant_id":grant_id,"sha256":grant.artifact_sha256,"size_bytes":bytes.len(),"body":content(&bytes)}),
            )
        }
        core::ToolAction::SubmitExperiment { .. } => {
            if let Some(refusal) = &captured.submission_refusal {
                (
                    "refused",
                    json!({"reason":refusal.reason,"permit_id":refusal.permit_id,
                    "batch_id":refusal.batch_id,"call_index":refusal.call_index,
                    "competing_execution_id":refusal.competing_execution_id,
                    "ownership_basis_key":refusal.basis_key,"ownership_basis_version":refusal.basis_version,
                    "this_call_dispatched":false,"execution_adopted":false,"new_reservation":false,
                    "output_bodies_disclosed":false,"remote_outcome_inferred":false}),
                )
            } else {
                let execution: execution::ExecutionData = parse(captured.get("execution")?)?;
                let attempt: execution::AttemptData = parse(captured.get("attempt")?)?;
                let collection_entity = owned_collection(&captured)?;
                let local = crate::worker_gate::collection_view(collection_entity)?;
                let permit: lab_core::experiments::PermitData =
                    parse(captured.get("experiment_permit")?)?;
                let recipient: lab_core::experiments::RecipientData =
                    parse(captured.get("experiment_recipient")?)?;
                collection_id = Some(local.collection_id.clone());
                let mut included = vec![];
                let uncertain = execution.hard_conflict || execution.ledger.needs_reconciliation();
                let completed =
                    local.binding.outcome == execution::LocalOutcome::Completed && !uncertain;
                if completed {
                    let instrument = lab_core::tiny::decode_instrument(
                        &public.read(&execution.instrument_sha256).map_err(storage)?,
                    )?;
                    let request = lab_core::tiny::validate_request(
                        &instrument,
                        &public.read(&execution.request_sha256).map_err(storage)?,
                    )?;
                    verify_tiny_output_provenance(
                        public,
                        &execution,
                        &local,
                        &instrument,
                        &request,
                        &captured,
                        archive_inputs,
                    )?;
                    for slot in &permit.output_policy.slots {
                        check(
                            output_policy(slot, &request.operation),
                            "owned output slot no longer qualifies",
                        )?;
                        let output = local
                            .binding
                            .outputs
                            .iter()
                            .find(|o| &o.slot == slot)
                            .ok_or_else(|| invalid("complete permitted output missing"))?;
                        let bytes = public.read(&output.artifact_sha256).map_err(storage)?;
                        check(
                            bytes.len() as u64 == output.size_bytes
                                && instrument
                                    .outputs
                                    .iter()
                                    .any(|o| o.slot == output.slot && o.required_on_success),
                            "owned output size or qualified declaration differs",
                        )?;
                        exposure.push(output.artifact_sha256.clone());
                        included.push(json!({"slot":output.slot,"sha256":output.artifact_sha256,"size_bytes":output.size_bytes,"body":content(&bytes)}));
                    }
                    for output in &local.binding.outputs {
                        let allowed = permit.output_policy.slots.contains(&output.slot);
                        inventory.push(json!({"slot":output.slot,"sha256":output.artifact_sha256,"size_bytes":output.size_bytes,"included":allowed,"omission_reason":if allowed{None}else{Some("outside_pre_authorized_output_policy")}}));
                    }
                }
                let mut hashes = exposure.clone();
                hashes.sort();
                hashes.dedup();
                experiment_exposures.push(lab_core::experiments::ExperimentExposure {
                    permit_id: permit.permit_id.clone(),
                    permit_version: recipient.permit_version,
                    execution_id: execution.execution_id.clone(),
                    recipient_version: 1,
                    collection_id: local.collection_id.clone(),
                    output_policy_sha256: permit.output_policy_sha256.clone(),
                    artifact_sha256: hashes,
                });
                (
                    if uncertain {
                        "uncertain"
                    } else if completed {
                        "completed"
                    } else {
                        "refused"
                    },
                    json!({"execution_id":execution.execution_id,"attempt_id":attempt.attempt_id,"collection_id":local.collection_id,"permit_id":permit.permit_id,"output_policy_sha256":permit.output_policy_sha256,
                "outcome":local.binding.outcome,"attempt_status":attempt.status,"outputs":included,"inventory":inventory,
                "consumption_command_id":local.binding.consumption_command_id,"consumption_sequence":local.binding.consumption_sequence,"receipt_sha256":local.binding.receipt_sha256,
                "execution_hard_conflict":execution.hard_conflict,"needs_reconciliation":execution.ledger.needs_reconciliation(),"nominal_reservation_nano_usd":execution.ledger.nominal_reservation(),
                "settlement_inferred":false,"model_accepted":false,"scientific_validity_established":false,"limitations":"Complete pre-authorized outputs of the exact owned experiment; failed output bodies are not disclosed. No capability or model-acceptance claim."}),
                )
            }
        }
        core::ToolAction::Experiment {
            execution_id,
            attempt_id,
            collection_id: expected_collection,
        } => {
            let execution: execution::ExecutionData = parse(captured.get("execution")?)?;
            let attempt: execution::AttemptData = parse(captured.get("attempt")?)?;
            if let Some(local_entity) = captured
                .entities
                .iter()
                .find(|e| e.kind == "local_collection" || e.kind == "remote_tiny_collection")
            {
                let local = crate::worker_gate::collection_view(local_entity)?;
                collection_id = Some(expected_collection.clone());
                let uncertain = execution.hard_conflict || execution.ledger.needs_reconciliation();
                // A completed historical read can be reconstructed in its original journal.
                // Refuse to create a new result body for an unresolved execution.
                if publish && uncertain && local.binding.outcome == execution::LocalOutcome::Completed {
                    return Err(invalid("uncertain experiment outputs cannot be disclosed"));
                }
                if local.binding.outcome != execution::LocalOutcome::Completed {
                    (
                        "refused",
                        json!({"reason":"unqualified_failed_experiment_outputs","execution_id":execution_id,"attempt_id":attempt_id,"collection_id":expected_collection,"outcome":local.binding.outcome,
                            "attempt_status":attempt.status,"needs_reconciliation":execution.ledger.needs_reconciliation(),
                            "execution_hard_conflict":execution.hard_conflict,"nominal_reservation_nano_usd":execution.ledger.nominal_reservation(),
                            "output_bodies_disclosed":false,"settlement_inferred":false}),
                    )
                } else {
                    let instrument = lab_core::tiny::decode_instrument(
                        &public.read(&execution.instrument_sha256).map_err(storage)?,
                    )?;
                    let request = lab_core::tiny::validate_request(
                        &instrument,
                        &public.read(&execution.request_sha256).map_err(storage)?,
                    )?;
                    verify_tiny_output_provenance(
                        public,
                        &execution,
                        &local,
                        &instrument,
                        &request,
                        &captured,
                        archive_inputs,
                    )?;
                    let scope = batch
                        .policy
                        .executions
                        .iter()
                        .find(|e| &e.execution_id == execution_id)
                        .ok_or_else(|| invalid("experiment scope missing"))?;
                    let granted: BTreeSet<_> = all_grants
                        .iter()
                        .filter(|g| scope.grant_ids.contains(&g.grant_id))
                        .map(|g| g.artifact_sha256.as_str())
                        .collect();
                    let mut included = vec![];
                    for output in &local.binding.outputs {
                        let allowed = output_policy(&output.slot, &request.operation);
                        let is_granted = granted.contains(output.artifact_sha256.as_str());
                        let reason = if !allowed {
                            Some("excluded_producer_slot")
                        } else if !is_granted {
                            Some("not_granted")
                        } else {
                            None
                        };
                        inventory.push(json!({"slot":output.slot,"sha256":output.artifact_sha256,"size_bytes":output.size_bytes,"included":reason.is_none(),"omission_reason":reason}));
                        if reason.is_none() {
                            let bytes = public.read(&output.artifact_sha256).map_err(storage)?;
                            check(
                                bytes.len() as u64 == output.size_bytes
                                    && instrument.outputs.iter().any(|s| s.slot == output.slot),
                                "tiny output differs from qualified closure",
                            )?;
                            exposure.push(output.artifact_sha256.clone());
                            included.push(json!({"slot":output.slot,"sha256":output.artifact_sha256,"size_bytes":output.size_bytes,"body":content(&bytes)}));
                        }
                    }
                    check(
                        !included.is_empty(),
                        "no permitted complete experiment output available",
                    )?;
                    (
                        "completed",
                        json!({"execution_id":execution_id,"attempt_id":attempt_id,"collection_id":expected_collection,
                        "consumption_command_id":local.binding.consumption_command_id,"consumption_sequence":local.binding.consumption_sequence,
                        "receipt_sha256":local.binding.receipt_sha256,"outputs":included,"inventory":inventory,
                        "execution_hard_conflict":execution.hard_conflict,"settlement_inferred":false,
                        "model_accepted":false,"scientific_validity_established":false,"limitations":"Collected local output and checker evidence; no capability or model-acceptance claim."}),
                    )
                }
            } else {
                let needs_reconciliation =
                    execution.hard_conflict || execution.ledger.needs_reconciliation();
                let status = if needs_reconciliation {
                    "uncertain"
                } else {
                    "pending"
                };
                (
                    status,
                    json!({"execution_id":execution_id,"attempt_id":attempt_id,"status":attempt.status,
                        "needs_reconciliation":needs_reconciliation,"execution_hard_conflict":execution.hard_conflict,
                        "nominal_reservation_nano_usd":execution.ledger.nominal_reservation(),"obligation_retained":true,
                        "remote_cancellation_inferred":false,"settlement_inferred":false}),
                )
            }
        }
    };
    let mut result_content = result_content;
    if captured
        .entities
        .iter()
        .any(|e| e.kind == "remote_tiny_collection")
    {
        result_content["cost_profile"] = json!(lab_core::worker_gate::COST_PROFILE);
        result_content["external_cost_known"] = json!(false);
        result_content["settlement_inferred"] = json!(false);
        if result_content
            .get("limitations")
            .and_then(Value::as_str)
            .is_some_and(|s| s.starts_with("Collected local output"))
        {
            result_content["limitations"]=json!("Collected remote output and fixed checker evidence; external cost remains unknown and its financial obligation is retained. No capability or model-acceptance claim.");
        }
    }
    exposure.sort();
    exposure.dedup();
    let body =
        encode(&json!({"status":status,"content":result_content,"exposed_evidence":exposure}))?;
    check(
        body.len() as u64 <= batch.policy.max_result_bytes,
        "complete tool result exceeds policy; not truncated or delivered",
    )?;
    let manifest = lab_core::canonical_record_bytes(
        &json!({"schema_version":1,"batch_id":batch.batch_id,"call_index":p.call_index,
        "call_id":call.call_id,"result_sha256":hash(&body),"result_bytes":body.len(),"status":status,"inventory":inventory,
        "exposed_evidence":exposure,"delivery":"not_attempted","complete_permitted_content":true}),
    )?;
    let body_ref = retain(private, &body, publish)?;
    let manifest_ref = retain(public, &manifest, publish)?;
    let result = core::ResultData {
        schema_version: 1,
        result_id: core::result_id(&p.batch_id, p.call_index),
        batch_id: p.batch_id,
        call_index: p.call_index,
        result_sha256: body_ref.sha256,
        result_bytes: body_ref.bytes,
        manifest_sha256: manifest_ref.sha256,
        manifest_bytes: manifest_ref.bytes,
        status: status.into(),
        grants: all_grants,
        source_collection_id: collection_id,
        exposed_evidence: exposure,
        experiment_exposures,
        submission_refusal: captured.submission_refusal.clone(),
        record_exposures,
    };
    Ok(core::Evidence::Resolve { captured, result, prediction_plan })
}
fn prepare(
    command: &Envelope,
    captured: core::Captured,
    public: &ArtifactStore,
    private: &ArtifactStore,
    matched_inputs: &[matched_reports::Inputs],
    publish: bool,
) -> Result<core::Evidence, LabError> {
    let core::Command::Prepare(p) = core::request(command)? else {
        return Err(invalid("prepare command required"));
    };
    let batch: core::BatchData = parse(captured.get("investigator_tool_batch")?)?;
    let owner: investigator::InvestigatorSessionData =
        parse(captured.get("investigator_session")?)?;
    let collection: provider::CollectionData = parse(captured.get("provider_collection")?)?;
    let carried_grants = grants(&captured)?;
    // Fail before creating any request artifact that cannot fit the current
    // execution scope. Retain the batch/results and every existing obligation.
    core::validate_carried_grants(&carried_grants)?;
    let mut carried_exposures = BTreeMap::new();
    let mut carried_records = BTreeSet::new();
    for entity in &captured.entities {
        let records = if entity.kind == "investigator_prepared_turn" {
            parse::<core::PreparedTurnData>(entity)?.record_exposures
        } else if entity.kind == "investigator_tool_result" {
            parse::<core::ResultData>(entity)?.record_exposures
        } else {
            vec![]
        };
        carried_records.extend(records);
        let exposures = if entity.kind == "investigator_prepared_turn" {
            parse::<core::PreparedTurnData>(entity)?.experiment_exposures
        } else if entity.kind == "investigator_tool_result" {
            parse::<core::ResultData>(entity)?.experiment_exposures
        } else {
            vec![]
        };
        for exposure in exposures {
            if let Some(prior) =
                carried_exposures.insert(exposure.execution_id.clone(), exposure.clone())
            {
                check(
                    prior == exposure,
                    "carried experiment exposure changes immutable binding",
                )?;
            }
        }
    }
    let experiment_exposures: Vec<_> = carried_exposures.into_values().collect();
    lab_core::experiments::validate_exposures(&experiment_exposures)?;
    let record_exposures: Vec<_> = carried_records.into_iter().collect();
    core::validate_record_exposures(&record_exposures)?;
    let mut results = vec![];
    for (index, call) in batch.calls.iter().enumerate() {
        let id = core::result_id(&batch.batch_id, index as u32);
        let entity = captured
            .entities
            .iter()
            .find(|e| e.key == format!("investigator_tool_result:{id}"))
            .ok_or_else(|| invalid("complete tool result set missing"))?;
        let result: core::ResultData = parse(entity)?;
        let bytes = private.read(&result.result_sha256).map_err(storage)?;
        check(
            bytes.len() as u64 == result.result_bytes,
            "private result size differs",
        )?;
        results.push(lab_context::continuation::OwnedToolResult {
            call_id: call.call_id.clone(),
            result_bytes: bytes,
        });
    }
    let input = lab_context::continuation::ComposeInput {
        route: owner.route.clone(),
        request_bytes: owned_request(&owner, public, private)?,
        normalized_report: collection_object(&collection, "normalized_report", private)?,
        private_continuation: collection_object(&collection, "continuation", private)?,
        policy: batch.policy,
        results,
    };
    let composed = (if command.command_type==core::study::REVISION {
        let revision=core::study::revision(command)?;
        let grant=&revision.evidence_grant;
        let bound=captured.entities.iter().find(|e|e.key==format!("scientific_grant:{}",grant.grant_id)).ok_or_else(||invalid("study outcome grant missing"))?;
        let parsed:science::GrantData=parse(bound)?;
        check(parsed.size_bytes<=lab_context::MAX_REQUEST_BYTES as u64,"study outcome packet too large")?;
        let bytes=public.read(&grant.artifact_sha256).map_err(storage)?;
        check(bytes.len() as u64==parsed.size_bytes,"study outcome size differs")?;
        study_results::verify(&captured,&bytes)?;
        let commit=&captured.get(core::study::FORECAST)?.data;
        let message=captured.get("message")?.data["content"].as_str().ok_or_else(||invalid("revision message missing"))?;
        lab_context::continuation::compose_study_revision(input,&owner.investigator_id,
            commit["source_collection_id"].as_str().ok_or_else(||invalid("study commitment source missing"))?,
            commit["arguments_sha256"].as_str().ok_or_else(||invalid("study commitment digest missing"))?,
            message.as_bytes(),grant,&bytes)
    } else if p.report_grants.is_some() {
        let reports = matched_inputs.iter().map(|input| input.verify(public)).collect::<Result<Vec<_>, _>>()?;
        lab_context::continuation::compose_with_matched_reports(input, reports.try_into()
            .map_err(|_| invalid("expected exactly the two granted comparison reports"))?)
    } else if let Some(policy) = p.tool_policy {
        if command.command_type == core::PREPARE_PERMIT_OFFER {
            let future = captured.future_policy.as_ref()
                .ok_or_else(|| invalid("permit offer requires an admitted future policy"))?;
            lab_context::continuation::compose_with_permit_offer(input, policy, &future.plan_sha256,
                owner.allowance.saturating_sub(owner.consumed_responses))
        } else {
            lab_context::continuation::compose_with_policy(input, policy)
        }
    } else {
        lab_context::continuation::compose(input)
    })
    .map_err(storage)?;
    let request_ref = retain(private, &composed.request_bytes, publish)?;
    let manifest_ref = retain(public, &composed.manifest_bytes, publish)?;
    let prepared = core::PreparedTurnData {
        schema_version: if captured.future_policy.is_some() {
            2
        } else {
            1
        },
        prepared_turn_id: p.prepared_turn_id,
        investigator_id: p.investigator_id,
        investigation_id: owner.investigation_id,
        batch_id: p.batch_id,
        source_collection_id: collection.collection_id,
        turn_index: owner.consumed_responses,
        request_sha256: request_ref.sha256,
        request_bytes: request_ref.bytes,
        manifest_sha256: manifest_ref.sha256,
        manifest_bytes: manifest_ref.bytes,
        grants: carried_grants,
        live_qualified: false,
        experiment_exposures,
        future_policy: captured.future_policy.clone(),
        record_exposures,
        prospective_collection_ids: captured.prospective_collection_ids.clone(),
    };
    Ok(core::Evidence::Prepare { captured, prepared })
}
fn derive(
    command: &Envelope,
    captured: core::Captured,
    public: &ArtifactStore,
    private: &ArtifactStore,
    archive_inputs: &TinyArchiveInputs,
    matched_inputs: &[matched_reports::Inputs],
    publish: bool,
) -> Result<core::Evidence, LabError> {
    match core::request(command)? {
        core::Command::Open(_) => open(captured, public, private),
        core::Command::Resolve(_) => resolve(command, captured, public, private, archive_inputs, publish),
        core::Command::Prepare(_) => prepare(command, captured, public, private, matched_inputs, publish),
        core::Command::PrepareOwnerFollowup(p) => {
            let owner: investigator::InvestigatorSessionData = parse(captured.get("investigator_session")?)?;
            let collection: provider::CollectionData = parse(captured.get("provider_collection")?)?;
            let mut prepared = core::owner_followup_template(&captured, &owner, &p)?;
            let message = captured.get("message")?.data["content"].as_str()
                .ok_or_else(|| invalid("owner follow-up message content missing"))?;
            let input = lab_context::continuation::ComposeInput {
                route: owner.route.clone(),
                request_bytes: owned_request(&owner, public, private)?,
                normalized_report: collection_object(&collection, "normalized_report", private)?,
                private_continuation: collection_object(&collection, "continuation", private)?,
                policy: captured.source_policy.clone().ok_or_else(|| invalid("owner follow-up source policy missing"))?,
                results: vec![],
            };
            let evidence_bytes = p.evidence_grant.as_ref().map(|bound| -> Result<Vec<u8>, LabError> {
                let key = format!("scientific_grant:{}", bound.grant_id);
                let row = captured.entities.iter().find(|row| row.key == key)
                    .ok_or_else(|| invalid("follow-up evidence grant missing"))?;
                let grant: science::GrantData = parse(row)?;
                check(grant.size_bytes <= lab_context::MAX_REQUEST_BYTES as u64,
                    "full follow-up evidence exceeds request limit")?;
                let bytes = public.read(&bound.artifact_sha256).map_err(storage)?;
                check(bytes.len() as u64 == grant.size_bytes, "full follow-up evidence length differs")?;
                Ok(bytes)
            }).transpose()?;
            let evidence = p.evidence_grant.as_ref().zip(evidence_bytes.as_deref());
            let composed = lab_context::continuation::compose_owner_followup_with_evidence(input, message.as_bytes(), p.tool_policy, evidence)
                .map_err(storage)?;
            let request = retain(private, &composed.request_bytes, publish)?;
            let manifest = retain(public, &composed.manifest_bytes, publish)?;
            prepared.request_sha256 = request.sha256;
            prepared.request_bytes = request.bytes;
            prepared.manifest_sha256 = manifest.sha256;
            prepared.manifest_bytes = manifest.bytes;
            Ok(core::Evidence::Prepare { captured, prepared })
        }
        core::Command::RecoverOutputLimit(p) => {
            let owner: investigator::InvestigatorSessionData = parse(captured.get("investigator_session")?)?;
            let collection: provider::CollectionData = parse(captured.get("provider_collection")?)?;
            let mut prepared: core::PreparedTurnData = parse(captured.get("investigator_prepared_turn")?)?;
            let previous = owned_request(&owner, public, private)?;
            let report = collection_object(&collection, "normalized_report", private)?;
            let composed = lab_context::continuation::compose_fable_output_limit_recovery(
                &previous, &report, p.max_output_tokens,
            ).map_err(storage)?;
            let request = retain(private, &composed.request_bytes, publish)?;
            let manifest = retain(public, &composed.manifest_bytes, publish)?;
            prepared.prepared_turn_id = p.prepared_turn_id;
            prepared.source_collection_id = p.source_collection_id;
            prepared.turn_index = owner.consumed_responses;
            prepared.request_sha256 = request.sha256;
            prepared.request_bytes = request.bytes;
            prepared.manifest_sha256 = manifest.sha256;
            prepared.manifest_bytes = manifest.bytes;
            Ok(core::Evidence::Prepare { captured, prepared })
        }
    }
}
impl ToolSnapshot {
    pub fn verify(self) -> Result<VerifiedToolCommand, LabError> {
        let evidence = derive(
            &self.command,
            self.captured,
            &self.artifacts,
            &self.private,
            &self.archive_inputs,
            &self.matched_inputs,
            true,
        )?;
        Ok(VerifiedToolCommand {
            command: self.command,
            generation: self.generation,
            artifact_root: self.artifacts.root().into(),
            private_root: self.private.root().into(),
            evidence,
        })
    }
}
impl Store {
    pub fn investigator_tools_admission(
        &self,
        command: &Envelope,
    ) -> Result<ToolAdmission, LabError> {
        lab_core::validate_envelope(command)?;
        core::validate(command)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            check(
                receipt.request_hash == request_hash(command)?,
                "command ID changed request",
            )?;
            return Ok(ToolAdmission::Retained(receipt));
        }
        let info = self.info()?;
        check(
            command
                .expected_head
                .as_ref()
                .is_none_or(|h| h == &info.head),
            "expected head changed",
        )?;
        let captured = core::capture(command, &SqlReader(&self.connection))?;
        let archive_inputs = capture_evaluation_archive_inputs(&captured,
            &SqlReader(&self.connection), &self.artifacts, &self.private_archives)?;
        let matched_inputs = matched_reports::capture(&captured, &SqlReader(&self.connection), &self.artifacts, &self.private_archives)?;
        for collection in captured
            .entities
            .iter()
            .chain(matched_inputs.iter().map(|row| &row.collection))
            .filter(|e| e.kind == "remote_tiny_collection")
        {
            crate::worker_gate::verify_accepted_collection(self, collection)?;
        }
        Ok(ToolAdmission::Pending(ToolSnapshot {
            command: command.clone(),
            generation: info.generation,
            artifacts: self.artifacts.clone(),
            private: self.private_artifacts.clone(),
            captured,
            archive_inputs,
            matched_inputs,
        }))
    }
    pub fn execute_investigator_tools(
        &mut self,
        verified: VerifiedToolCommand,
    ) -> Result<Receipt, LabError> {
        check(
            read_info(&self.connection)?.generation == verified.generation
                && self.artifacts.root() == verified.artifact_root
                && self.private_artifacts.root() == verified.private_root,
            "tool capability belongs to another store",
        )?;
        self.execute_investigator_tools_bound(&verified.command, &verified.evidence)
    }
}
pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    public: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    let captured = core::capture(command, reader)?;
    let archive_inputs = capture_evaluation_archive_inputs(&captured, reader, public, archives)?;
    let matched_inputs = matched_reports::capture(&captured, reader, public, archives)?;
    let evidence = derive(command, captured, public, private, &archive_inputs, &matched_inputs, false)?;
    core::decide(command, reader, &evidence)
}

fn capture_evaluation_archive_inputs(
    captured: &core::Captured,
    reader: &impl StateReader,
    public: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<TinyArchiveInputs, LabError> {
    if captured.prospective_evaluation.is_some() {
        capture_collected_tiny_archive_inputs(captured.get("execution")?, reader, public, archives)
    } else {
        Ok(TinyArchiveInputs::new())
    }
}

#[cfg(test)]
#[path = "../tests/support/prospective_result_reads.rs"]
mod prospective_result_reads;

#[cfg(test)]
#[path = "../tests/support/prospective_capture.rs"]
mod prospective_capture;
