//! Witnesses are derived from the retained native create and the installed
//! receiver's bounded provider reads. Replaying an event repeats every byte check.
use super::{invalid, native_create_observation as create, stdout, Operation, RawObject};
use crate::{storage, SqlReader, Store};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    activation, execution as ex, olmo, remote::ObjectRef, sandbox as core, Envelope, LabError,
    StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    #[serde(default, skip_serializing_if="Option::is_none")]
    paged_proof: Option<PagedProof>,
    #[serde(default,skip_serializing_if="Option::is_none")]
    archive_proof:Option<PagedProof>,
    schema: String,
    query: ObjectRef,
    response_frame: ObjectRef,
    observed_monotonic_ns: u64,
    result: ObjectRef,
    witness: ObjectRef,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stream {
    request: RawObject,
    frames: Vec<RawObject>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Reply<T=Stream> {
    schema: String,
    query_sha256: String,
    complete: bool,
    account: Operation,
    task: Operation,
    wait: Operation,
    stdout: T,
    stderr: T,
}
#[path = "sandbox_olmo_public_inspector.rs"]
pub(super) mod public_inspector;

struct Source {
    archive_reader_sha:Option<String>,
    paged_reader_sha: Option<String>,
    public_inspector: Option<public_inspector::Selection>,
    stage: olmo::StageUse,
    sequence: u64,
    generation: String,
    deployment_sha: String,
    sender_sha: String,
    workspace: String,
    name: String,
    client_reference: String,
    sandbox: String,
    create_app: Option<String>,
    create_sha: String,
    gpu: String,
    publication_volume: String,
}

/// The original SandboxCreate wire and the deployment selected by its ticket
/// must independently name the same app. A legacy wait has no app field.
fn wait_create_app(origin: &Value, deployment: &Value, deployment_sha: &str) -> Option<String> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    if sagrada_lab::sha256(&lab_core::canonical_record_bytes(deployment).ok()?) != deployment_sha {
        return None;
    }
    let app = deployment["app_id"].as_str()?;
    lab_core::validate_id(app.strip_prefix("ap-")?).ok()?;
    let frame = STANDARD.decode(origin["frame_base64"].as_str()?).ok()?;
    let record = lab_core::decode_record_json(&frame).ok()?;
    let raw = STANDARD.decode(record["prepared_proto_base64"].as_str()?).ok()?;
    let mut wire = raw.as_slice();
    let mut selected = None;
    while !wire.is_empty() {
        if let (1, field) = stdout::field(&mut wire).ok()? {
            match field {
                stdout::Field::Bytes(id) if selected.is_none() && id == app.as_bytes() => selected = Some(app),
                _ => return None,
            }
        }
    }
    selected.map(str::to_owned)
}

fn entity<T: serde::de::DeserializeOwned>(r: &impl StateReader, k: &str) -> Result<T, LabError> {
    serde_json::from_value(
        r.entity(k)?
            .ok_or_else(|| invalid("Missing OLMo source entity"))?
            .data,
    )
    .map_err(storage)
}
fn receipt_admission(
    reader: &impl StateReader, execution: &ex::ExecutionData, profile: Option<core::NativeCreateProfile>,
) -> Result<activation::AdmittedEffect, LabError> {
    let binding = if matches!(profile,Some(core::NativeCreateProfile::OlmoPublicInspector|core::NativeCreateProfile::OlmoStagedRole)) {
        super::olmo_probe::public_inspector::original_admission(reader, execution)?
    } else {
        activation::execution_binding(reader, execution)?
    };
    binding.ok_or_else(|| invalid("OLMo activation missing"))
}

fn source(
    reader: &impl StateReader,
    private: &ArtifactStore,
    archives: &ArchiveStore,
    attempt: &str,
) -> Result<Source, LabError> {
    let (_, a) = ex::attempt(reader, attempt)?;
    let (_, e) = ex::execution(reader, &a.execution_id)?;
    let custody: core::NativeCreateCustody = entity(
        reader,
        &format!("native_checkpoint_create_custody:{attempt}"),
    )?;
    let bound = receipt_admission(reader, &e, custody.receipt_profile)?;
    let activation::Effect::Olmo { role, .. } = bound.effect.effect else {
        return Err(invalid("Not a supervised OLMo effect"));
    };
    let activation: activation::ActivationData = entity(
        reader,
        &format!("authority_activation:{}", bound.activation.activation_id),
    )?;
    let [activation::Capability::Olmo { campaign, .. }] =
        activation.document.capabilities.as_slice()
    else {
        return Err(invalid("OLMo campaign missing"));
    };
    let resolved_campaign=lab_core::olmo_recovery::selected_campaign(reader,&activation.activation_id,campaign,role,attempt)?;
    let campaign=resolved_campaign.as_ref();
    let campaign_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(
        &serde_json::to_value(campaign).map_err(storage)?,
    )?);
    let stage = olmo::stage_use(reader, &campaign_sha, role)?
        .ok_or_else(|| invalid("OLMo stage has no consumed start"))?;
    let selected = &campaign.stages[&role];
    let raw = archives
        .read(&selected.sender_release_sha256)
        .map_err(storage)?;
    let sender = lab_core::decode_record_json(&raw)?;
    if activation.activation_id != bound.activation.activation_id
        || stage.attempt_id != attempt
        || stage.execution_id != e.execution_id
        || stage.request_sha256 != e.request_sha256
        || a.consumption_command_id.as_ref() != Some(&stage.consumption_command_id)
        || a.worker_id.as_ref() != Some(&stage.worker_id)
        || stage.activation_id != activation.activation_id
        || e.hard_conflict
        || sender["deployment_sha256"] != selected.deployment_sha256
        || sender["expected_workspace_id"] != campaign.workspace_id
        || sender["generation"] != activation.document.target_generation
    {
        return Err(invalid("OLMo start, campaign or sender differs"));
    }
    let text = |v: &Value| {
        v.as_str()
            .map(str::to_owned)
            .ok_or_else(|| invalid("OLMo account selection missing"))
    };
    let workspace = campaign.workspace_id.clone();
    let name = text(&sender["expected_workspace_name"])?;
    let client_reference = text(&sender["expected_client_reference_sha256"])?;
    let native: core::NativeCreateObservation = entity(
        reader,
        &format!("native_checkpoint_create_observation:{attempt}"),
    )?;
    if custody.consumption_command_id != stage.consumption_command_id
        || !native.response_bound
        || native.consumption_sequence != custody.consumption_sequence
        || native.request != custody.request
    {
        return Err(invalid(
            "OLMo original create did not resolve to an owned reply",
        ));
    }
    let request = create::original(private, &custody.request, super::MAX_OLMO_CREATE_CUSTODY)?;
    let origin: Value = serde_json::from_slice(&request).map_err(storage)?;
    if origin["ticket"]["deployment_sha256"] != selected.deployment_sha256
        || origin["ticket"]["request_sha256"] != e.request_sha256
    {
        return Err(invalid("OLMo create ticket differs from its enrollment"));
    }
    let wire = create::original(
        private,
        native
            .response_frame
            .as_ref()
            .ok_or_else(|| invalid("OLMo create response missing"))?,
        super::MAX_FRAME + 4,
    )?;
    let public_inspector = public_inspector::Selection::from_sender(&sender, role, &origin, archives)?;
    let staged=super::staged_transport::owned_wire(&sender,&origin,role)?;
    if (custody.receipt_profile==Some(core::NativeCreateProfile::OlmoStagedRole)) != staged.is_some()
       || (custody.receipt_profile==Some(core::NativeCreateProfile::OlmoPublicInspector)) != public_inspector.is_some() {
        return Err(invalid("Inspector custody and sender select different receipts"));
    }
    let create_app = wait_create_app(&origin, &sender["deployment"], &selected.deployment_sha256);
    let created = create::verify_staged_or_enrolled(&request, &wire, &workspace, &name, &client_reference,
        public_inspector.as_ref(), create_app.as_deref(),staged.as_deref())?;
    Ok(Source {
        archive_reader_sha:possible_reader_from_map(&sender,include_bytes!("archive-reader-sources.json"),"f8124ceaffd582c610f18aff2d704baa5fa683e414453531d23706915f6f284c")?,
        paged_reader_sha: possible_reader(&sender)?,
        public_inspector,
        stage,
        sequence: custody.consumption_sequence,
        generation: activation.document.target_generation,
        deployment_sha: selected.deployment_sha256.clone(),
        sender_sha: selected.sender_release_sha256.clone(),
        workspace,
        name,
        client_reference,
        sandbox: created.sandbox_id,
        create_app,
        create_sha: created.response_sha256,
        gpu: text(&sender["deployment"]["gpu"])?,
        publication_volume: campaign.publication_volume_id.clone(),
    })
}
pub(super) fn verified_staged_role_create(
    reader:&impl StateReader,private:&ArtifactStore,archives:&ArchiveStore,attempt:&str,workspace:&str,client:&str,
)->Result<create::VerifiedCreateBytes,LabError>{
    let owned=source(reader,private,archives,attempt)?;
    if owned.name!=workspace || owned.client_reference!=client{return Err(invalid("Wrong staged account or client"));}
    Ok(create::VerifiedCreateBytes{sandbox_id:owned.sandbox,response_sha256:owned.create_sha})
}
pub(super) fn verified_public_inspector_create(
    reader: &impl StateReader, private: &ArtifactStore, archives: &ArchiveStore, attempt: &str,
    workspace_name: &str, client_reference: &str,
) -> Result<create::VerifiedCreateBytes, LabError> {
    let owned = source(reader, private, archives, attempt)?;
    if owned.public_inspector.is_none() || owned.name != workspace_name || owned.client_reference != client_reference {
        return Err(invalid("Inspector create receipt differs from the requested account or client"));
    }
    Ok(create::VerifiedCreateBytes { sandbox_id: owned.sandbox, response_sha256: owned.create_sha })
}

impl Source {
    fn query(&self, deadline: u64) -> Result<Vec<u8>, LabError> {
        lab_core::canonical_record_bytes(
            &json!({"schema":"olmo-native-readback-query/1","generation":self.generation,
            "attempt_id":self.stage.attempt_id,"consumption_sequence":self.sequence,
            "deployment_sha256":self.deployment_sha,"create_reply_sha256":self.create_sha,
            "sandbox_id":self.sandbox,"deadline_monotonic_ns":deadline}),
        )
    }
}
#[derive(Deserialize)]
struct Completion {
    complete: bool,
}

// The sender starts with three empty RPC dictionaries and two null streams.
// A partial response is evidence of an incomplete read, never a terminal result.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unstarted {}

#[derive(Deserialize)]
#[serde(untagged)]
enum IncompleteRpc {
    Unstarted(Unstarted),
    Started(Operation),
}

impl IncompleteRpc {
    fn matches(&self, method: &str) -> bool {
        match self {
            Self::Unstarted(_) => true,
            Self::Started(op) => op.method == method,
        }
    }
    fn has_response(&self) -> bool {
        matches!(self, Self::Started(op) if op.response.is_some())
    }
}

fn provided_phase<'de, D: serde::Deserializer<'de>>(input: D) -> Result<Option<String>, D::Error> {
    String::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncompleteReply {
    schema: String,
    query_sha256: String,
    complete: bool,
    account: IncompleteRpc,
    task: IncompleteRpc,
    wait: IncompleteRpc,
    // Both stream fields must be present, even when the sender could not read them.
    #[serde(deserialize_with = "Option::<Stream>::deserialize")]
    stderr: Option<Stream>,
    #[serde(deserialize_with = "Option::<Stream>::deserialize")]
    stdout: Option<Stream>,
    #[serde(default, deserialize_with = "provided_phase")]
    failure_phase: Option<String>,
}

fn unpack(raw: &[u8], query: &[u8]) -> Result<Reply, LabError> {
    let (header, body) = raw
        .split_at_checked(4)
        .ok_or_else(|| invalid("OLMo readback framing"))?;
    if body.is_empty()
        || body.len() > super::MAX_FRAME
        || u32::from_be_bytes(header.try_into().unwrap()) as usize != body.len()
    {
        return Err(invalid("OLMo readback size differs"));
    }
    let malformed = || invalid("Malformed OLMo terminal readback reply");
    let status: Completion = serde_json::from_slice(body).map_err(|_| malformed())?;
    if !status.complete {
        let partial: IncompleteReply = serde_json::from_slice(body).map_err(|_| malformed())?;
        if partial.complete || partial.schema != "olmo-native-readback-original/1"
            || partial.query_sha256 != sagrada_lab::sha256(query)
            || !partial.account.matches("TokenInfoGet") || !partial.task.matches("SandboxGetTaskId")
            || !partial.wait.matches("SandboxWait")
        {
            return Err(malformed());
        }
        // Legacy senders have no phase. Report only the evidence actually present
        // in their frame. A missing response says nothing about provider execution.
        let legacy = match [partial.account.has_response(), partial.task.has_response(),
                            partial.wait.has_response(), partial.stderr.is_some(), partial.stdout.is_some()] {
            [false, false, false, false, false] => "OLMo terminal observation incomplete: no account response recorded",
            [true, false, false, false, false] => "OLMo terminal observation incomplete: no task response recorded",
            [true, true, false, false, false] => "OLMo terminal observation incomplete: no wait response recorded",
            [true, true, true, false, false] => "OLMo terminal observation incomplete: no stderr stream recorded",
            [true, true, true, true, false] => "OLMo terminal observation incomplete: no stdout stream recorded",
            [true, true, true, true, true] => "OLMo terminal observation incomplete despite populated response fields",
            _ => return Err(malformed()),
        };
        return Err(match partial.failure_phase.as_deref() {
            None => invalid(legacy),
            Some(phase @ ("open_client" | "account" | "task" | "wait" | "stderr" | "stdout"
                          | "sender_check" | "close_client" | "deadline")) =>
                invalid(&format!("OLMo terminal observation incomplete during {phase}")),
            Some(_) => malformed(),
        });
    }
    // Keep the complete protocol strict, including its original set of keys.
    serde_json::from_slice(body).map_err(|_| malformed())
}
fn bytes(
    stream: &Stream,
    sandbox: &str,
    task: &str,
    fd: u8,
    max: usize,
) -> Result<Vec<u8>, LabError> {
    if stream.frames.len() > 256 {
        return Err(invalid("OLMo log frame count"));
    }
    let mut budget = max + 65536;
    let mut frames = Vec::new();
    for frame in &stream.frames {
        let raw = frame.bytes(budget)?;
        budget -= raw.len();
        frames.push(raw);
    }
    stdout::olmo_stream(
        sandbox,
        task,
        fd,
        &stream.request.bytes(1024)?,
        &frames,
        max,
    )
}
fn guest_witness(stderr: &[u8]) -> Result<Vec<u8>, LabError> {
    let canonical = lab_core::canonical_record_bytes(
        &json!({"schema":"olmo-guest-identity/1","uids":[10001,10001,10001],
        "gids":[10001,10001,10001],"groups":[],"cap_eff":0,"no_new_privs":1}),
    )?;
    let mut records = stderr.split(|&b| b == b'\n').filter(|line| {
        line.windows(21)
            .any(|part| part == b"olmo-guest-identity/1")
    });
    if records.next() != Some(canonical.as_slice()) || records.next().is_some() {
        return Err(invalid(
            "OLMo guest identity witness absent, duplicated or unauthenticated",
        ));
    }
    Ok(canonical)
}

fn reader_workspace(stderr: &[u8], stage: &olmo::StageUse) -> Result<(), LabError> {
    let marker = b"olmo-reader-workspace/1";
    let mut witnesses = stderr.split(|&b| b == b'\n').filter(|line|
        line.windows(marker.len()).any(|part| part == marker));
    if matches!(stage.role, olmo::Role::ReadUpdate2 | olmo::Role::ReadUpdate3) {
        let expected = lab_core::canonical_record_bytes(&json!({"schema":"olmo-reader-workspace/1",
            "role":stage.role.label(),"execution_id":stage.execution_id,"attempt_id":stage.attempt_id}))?;
        if witnesses.next() != Some(expected.as_slice()) {
            return Err(invalid("Independent reader workspace observation differs"));
        }
    }
    if witnesses.next().is_some() {
        return Err(invalid("Unexpected or repeated reader workspace observation"));
    }
    Ok(())
}
const MANIFEST: &str = "1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf";
fn inspect(raw: &[u8], gpu: &str) -> Result<(), LabError> {
    let v = lab_core::decode_record_json(raw)?;
    let input = &v["prospective"];
    let observed = &v["gpu"];
    let assets = &v["asset_mount"];
    let free = observed["free_bytes"].as_u64().unwrap_or_default();
    let model_name = observed["name"]
        .as_str()
        .unwrap_or_default()
        .to_ascii_uppercase();
    let family = match gpu {
        "A100-40GB" | "A100-80GB" => "A100",
        "H100" => "H100",
        "L40S" => "L40S",
        _ => return Err(invalid("Unknown selected GPU")),
    };
    let capacity = observed["total_bytes"].as_u64().unwrap_or_default();
    if v["schema"] != "olmo-worker-local-observation/1"
        || v["training_started"] != false
        || v["dispatch_authorized"] != false
        || input["model"] != "allenai/OLMo-2-0425-1B"
        || input["revision"] != "a1847dff35000b4271fa70afc5db10fd29fedbdf"
        || input["plan_sha256"] != olmo::PLAN
        || input["writer_command_sha256"] != olmo::WRITER
        || input["asset_manifest_sha256"] != MANIFEST
        || input["cache_receipt_sha256"]
            != "11c684f3a9f6b38ff2c01aae97451ed197512ae4e883d04ecb25e267321d44be"
        || input["updates"] != 3
        || input["checkpoint_updates"] != json!([2, 3])
        || input["asset_files"] != 7
        || observed["device"] != "cuda:0"
        || !model_name.contains(family)
        || free <= 23_919_833_120
        || capacity < free
        || (gpu == "A100-80GB" && capacity < 75_000_000_000)
        || (gpu == "A100-40GB" && capacity > 48_000_000_000)
        || observed["native_bf16_profile"]
            != "single-process single-device CUDA BF16 with FP32 masters; no DDP"
        || assets["flat_asset_bytes_verified"] != true
        || assets["files"] != 7
        || assets["manifest_sha256"] != MANIFEST
        || assets["asset_root"] != "/assets/olmo"
        || assets["verified_payload_bytes"] != input["asset_bytes"]
        || assets["verified_payload_bytes"]
            .as_u64()
            .unwrap_or_default()
            < 1_000_000_000
    {
        return Err(invalid(
            "Original GPU inspector did not witness the selected CUDA model, assets and plan",
        ));
    }
    let roots = &v["mounts"];
    let mut pools = BTreeMap::new();
    for (role, path, ro) in [
        ("asset_root", "/assets/olmo", true),
        ("scratch_root", "/scratch/olmo", false),
        ("publication_root", "/published/olmo", false),
    ] {
        let row = &roots[role];
        if row["path"] != path || row["read_only"] != ro {
            return Err(invalid("OLMo inspector mount mismatch"));
        }
        if !ro {
            let device = row["device"]
                .as_u64()
                .ok_or_else(|| invalid("OLMo mount device missing"))?;
            let available = row["free_bytes"]
                .as_u64()
                .ok_or_else(|| invalid("OLMo mount space missing"))?;
            let v = pools.entry(device).or_insert((available, 0u64));
            v.0 = v.0.min(available);
            v.1 += 2 * 17_939_874_840;
        }
    }
    if pools.values().any(|(free, floor)| free <= floor) {
        return Err(invalid("Insufficient inspected writable storage"));
    }
    Ok(())
}
fn parent(raw: &[u8], gpu: &str) -> Result<(), LabError> {
    let v: Value = serde_json::from_slice(raw).map_err(storage)?;
    let runtime = &v["runtime"];
    let built = &v["construction"];
    let cuda = &runtime["cuda_device"];
    let family = match gpu {
        "A100-40GB" | "A100-80GB" => "A100",
        "H100" => "H100",
        "L40S" => "L40S",
        _ => return Err(invalid("Unknown parent GPU")),
    };
    let tokenizer = built["files"]
        .as_array()
        .and_then(|files| files.iter().find(|f| f["path"] == "tokenizer.json"));
    if v["schema"] != "language-parent-probe/1"
        || v["route"] != "pinned_pretrained"
        || v["construction_sha256"]
            != "b3047c67ff68af438af5c19a4d125957b362070fb5159764142dc97f5513bed8"
        || v["asset_manifest_sha256"] != MANIFEST
        || runtime["device"] != "cuda:0"
        || runtime["system"] != "Linux"
        || runtime["operation_compute_policy"] != json!(["cuda", true, "torch.bfloat16"])
        || cuda["visible_device_count"] != 1
        || cuda["selected_device_index"] != 0
        || !cuda["name"]
            .as_str()
            .is_some_and(|name| name.to_ascii_uppercase().contains(family))
        || v["runtime_sha256"] != sagrada_lab::sha256(&lab_core::canonical_record_bytes(runtime)?)
        || built["schema"] != "olmo-offline-construction/1"
        || built["manifest_sha256"] != MANIFEST
        || built["model"] != "allenai/OLMo-2-0425-1B"
        || built["revision"] != "a1847dff35000b4271fa70afc5db10fd29fedbdf"
        || built["device"] != "cuda:0"
        || built["bf16"] != true
        || built["master_dtype"] != "torch.float32"
        || built["pinned_pretrained_bytes_loaded"] != true
        || built["generated_fixture_only"] != false
        || tokenizer.is_none_or(|f| f["sha256"] != v["tokenizer_sha256"])
        || [
            "trained",
            "provider_verified",
            "accepted",
            "capability_confirmed",
        ]
        .iter()
        .any(|field| v[field] != false)
    {
        return Err(invalid(
            "OLMo parent failed to prove its original pinned pretrained CUDA construction",
        ));
    }
    for id in ["parent_tensor_sha256", "tokenizer_sha256", "runtime_sha256"] {
        lab_core::validate_digest(
            v[id]
                .as_str()
                .ok_or_else(|| invalid("Missing OLMo parent tensor identity"))?,
        )?;
    }
    Ok(())
}

fn verify(
    s: &Source,
    query: &[u8],
    response: &[u8],
    observed: u64,
) -> Result<(String, Vec<u8>, Vec<u8>), LabError> {
    verify_mode(s,query,response,observed,false)
}

fn verify_mode(s:&Source,query:&[u8],response:&[u8],observed:u64,paged:bool)
    ->Result<(String,Vec<u8>,Vec<u8>),LabError>{
    verify_protocol(s,query,response,observed,if paged{2}else{1})
}

fn verify_protocol(s:&Source,query:&[u8],response:&[u8],observed:u64,protocol:u8)
    ->Result<(String,Vec<u8>,Vec<u8>),LabError>{
    let wire_schema=match protocol {1=>"olmo-native-readback-original/1",2=>"olmo-native-readback-paged/2",
        3=>"olmo-native-readback-archive/3",_=>return Err(invalid("Unknown inspector transport protocol"))};
    let sent = lab_core::decode_record_json(query)?;
    let deadline = sent["deadline_monotonic_ns"]
        .as_u64()
        .ok_or_else(|| invalid("OLMo readback deadline missing"))?;
    if query != s.query(deadline)? || observed == 0 || observed >= deadline {
        return Err(invalid("OLMo readback outside its selected exchange"));
    }
    enum Streams { Original(Stream,Stream), Paged(paged_wire::Pages,paged_wire::Pages), Archive(Operation,Operation) }
    let (schema,complete,hash,account,task_rpc,wait,streams)=if protocol==3 {
        if s.stage.role!=olmo::Role::Inspector || s.stage.attempt_id!=ATTEMPT || s.sequence!=1446 ||
           s.sandbox!="sb-bzV9ENKaE8nQsvo3MVW5BV" || s.create_app.as_deref()!=Some(archive_wire::APP){
            return Err(invalid("Archive reader requires the original inspector, sandbox and app"));}
        let r=archive_wire::unpack(response,query)?;
        (r.schema,r.complete,r.query_sha256,r.account,r.task,r.wait,Streams::Archive(r.stderr,r.stdout))
    }else if protocol==2 {
        if s.stage.role!=olmo::Role::Inspector || s.stage.attempt_id!=ATTEMPT || s.sequence!=1446 {
            return Err(invalid("Paged readback outside the selected inspector"));
        }
        let r=paged_wire::unpack(response,query)?;
        (r.schema,r.complete,r.query_sha256,r.account,r.task,r.wait,Streams::Paged(r.stderr,r.stdout))
    }else{
        let r=unpack(response,query)?;
        (r.schema,r.complete,r.query_sha256,r.account,r.task,r.wait,Streams::Original(r.stderr,r.stdout))
    };
    if !complete || schema!=wire_schema
        || hash!=sagrada_lab::sha256(query) {return Err(invalid("OLMo readback incomplete or outside its selected exchange"));}
    let account = create::rpc_response(&account, "TokenInfoGet", b"", 256 * 1024)?;
    let (token, workspace, name) = stdout::token_identity(&account)?;
    let selected = lab_core::canonical_record_bytes(
        &json!({"schema_version":1,"profile":"rust_modal_selected_client_v1",
        "endpoint":"https://api.modal.com","client_type":"CLIENT_TYPE_CLIENT","token_id":token}),
    )?;
    if workspace != s.workspace
        || name != s.name
        || sagrada_lab::sha256(&selected) != s.client_reference
    {
        return Err(invalid(
            "OLMo readback provider account differs from the enrolled create",
        ));
    }
    let task = stdout::terminal_task(&create::rpc_response(
        &task_rpc,
        "SandboxGetTaskId",
        &super::prepare_read("task", &s.sandbox)?,
        8192,
    )?)?;
    stdout::successful_olmo_wait(&create::rpc_response(
        &wait,
        "SandboxWait",
        &super::prepare_read("status", &s.sandbox)?,
        8192,
    )?, s.create_app.as_deref())?;
    let (stderr,mut result)=match streams{
        Streams::Original(err,out)=>(bytes(&err,&s.sandbox,&task,2,65536)?,bytes(&out,&s.sandbox,&task,1,1024*1024)?),
        Streams::Archive(err,out)=>(archive_wire::output(&err,&task,2)?,archive_wire::output(&out,&task,1)?),
        Streams::Paged(err,out)=>{
            if task!=TASK {return Err(invalid("Paged inspector task differs from the selected original"));}
            (paged_wire::output(&err,&s.sandbox,&task,2,65536)?,paged_wire::output(&out,&s.sandbox,&task,1,1024*1024)?)
        }
    };
    let witness = guest_witness(&stderr)?;
    reader_workspace(&stderr, &s.stage)?;

    if !s.stage.role.numerical() && result.last() == Some(&b'\n') {
        result.pop();
    }
    match s.stage.role {
        olmo::Role::Inspector => match &s.public_inspector {
            Some(selection) => selection.check(&result, &s.gpu)?,
            None => inspect(&result, &s.gpu)?,
        },
        olmo::Role::Parent => parent(&result, &s.gpu)?,
        olmo::Role::Writer | olmo::Role::ReadUpdate2 | olmo::Role::ReadUpdate3 => {}
    }
    Ok((task, result, witness))
}
fn pin(raw: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NumericalReport<'a> {
    schema: String,
    binding_id: String,
    request_sha256: String,
    delivery_sha256: Option<String>,
    remote_job_id: String,
    remote_invocation_id: String,
    status: String,
    #[serde(borrow)]
    result: &'a serde_json::value::RawValue,
    #[serde(borrow)]
    error: &'a serde_json::value::RawValue,
}
fn selected_result(
    s: &Source,
    r: &impl StateReader,
    public: &ArtifactStore,
    private: &ArtifactStore,
    task_id: &str,
    stdout: Vec<u8>,
) -> Result<Vec<u8>, LabError> {
    if !s.stage.role.numerical() {
        return Ok(stdout);
    }
    let attempt = &s.stage.attempt_id;
    let task: olmo::NativeTask = entity(r, &format!("olmo_native_task:{attempt}"))?;
    let grant: olmo::PublicationGrant = entity(r, &format!("olmo_publication_grant:{attempt}"))?;
    let receipts: olmo::PublicationReports =
        entity(r, &format!("olmo_publication_receipt:{attempt}"))?;
    let intent: core::PhaseIntent = entity(r, &format!("sandbox_bootstrap_intent:{attempt}"))?;
    let packet = create::original(private, &grant.packet, 768 * 1024)?;
    let packet: Value = serde_json::from_slice(&packet).map_err(storage)?;
    let delivered = &packet["input"]["grant"];
    let report: NumericalReport = serde_json::from_slice(&stdout).map_err(storage)?;
    let writer = s.stage.role == olmo::Role::Writer;
    let [original] = receipts.reports.as_slice() else {
        return Err(invalid(
            "Exactly one non-conflicting TLS report is required",
        ));
    };
    if task.stage != s.stage
        || task.sandbox_id != s.sandbox
        || task.task_id != task_id
        || task.create_reply_sha256 != s.create_sha
        || task.consumption_sequence != s.sequence
        || grant.schema != "olmo-rust-publication-grant/1"
        || grant.task != task
        || intent.attempt_id != *attempt
        || intent.payload != grant.packet
        || receipts.schema != "olmo-rust-publication-reports/1"
        || receipts.attempt_id != *attempt
        || receipts.sandbox_id != s.sandbox
        || receipts.task_id != task_id
        || receipts.binding_id != report.binding_id
        || receipts.request_sha256 != report.request_sha256
        || delivered["binding_id"] != report.binding_id
        || delivered["request_sha256"] != report.request_sha256
        || delivered["remote_job_id"] != s.sandbox
        || delivered["remote_invocation_id"] != task_id
        || report.remote_job_id != s.sandbox
        || report.remote_invocation_id != task_id
        || report.schema
            != (if writer {
                "language-worker-report/1"
            } else {
                "language-reader-report/1"
            })
        || (if writer {
            report.delivery_sha256.is_some()
        } else {
            report
                .delivery_sha256
                .as_deref()
                .is_none_or(|d| delivered["delivery_sha256"] != d)
        })
        || report.status != "completed"
        || report.error.get() != "null"
        || !report.result.get().starts_with('{')
        || original != &pin(&stdout)
        || create::original(private, original, 1024 * 1024)? != stdout
    {
        return Err(invalid("Numerical TLS report, original stdin, worker grant, and terminal provider bytes disagree"));
    }
    let id = olmo::stage_id(&s.stage.campaign_sha256, olmo::Role::Parent);
    let parent: olmo::Readback = entity(r, &format!("olmo_stage_readback:{id}"))?;
    if parent.stage.campaign_sha256 != s.stage.campaign_sha256
        || parent.stage.role != olmo::Role::Parent
        || parent.stage.activation_id != s.stage.activation_id
        || parent.task_id == task_id
        || parent.sandbox_id == s.sandbox
    {
        return Err(invalid("Original OLMo parent readback required"));
    }
    let anchor: Value =
        serde_json::from_slice(&create::original(private, &parent.result, 1024 * 1024)?)
            .map_err(storage)?;
    let request = public.read(&s.stage.request_sha256).map_err(storage)?;
    if request.is_empty()
        || request.len() > 1024 * 1024
        || sagrada_lab::sha256(&request) != s.stage.request_sha256
    {
        return Err(invalid("Original scientific request missing"));
    }
    let result = report.result.get().as_bytes();
    crate::olmo_workload_roles::verify_hosted_output(
        s.stage.role,
        result,
        &request,
        anchor["parent_tensor_sha256"]
            .as_str()
            .ok_or_else(|| invalid("Parent tensor identity missing"))?,
        anchor["runtime_sha256"]
            .as_str()
            .ok_or_else(|| invalid("Parent runtime missing"))?,
        &s.stage.execution_id,
        attempt,
        &s.publication_volume,
    )?;
    lab_core::disclosure::require_disclosable(r, &sagrada_lab::sha256(result))?;
    Ok(result.to_vec())
}
fn evidence(
    s: &Source,
    r: &impl StateReader,
    public: &ArtifactStore,
    private: &ArtifactStore,
    sha: &str,
) -> Result<ex::Evidence, LabError> {
    let raw = private.read(sha).map_err(storage)?;
    if raw.len() > 16384 {
        return Err(invalid("OLMo readback journal too large"));
    }
    let j: Journal = serde_json::from_slice(&raw).map_err(storage)?;
    let protocol=match (&j.paged_proof,&j.archive_proof){
        (None,None)=>1,(Some(p),None) if p.origin.protocol()?==2=>2,(None,Some(p)) if p.origin.protocol()?==3=>3,
        _=>return Err(invalid("Ambiguous inspector receipt origin"))};
    if j.schema != exchange_schema(protocol)
        || lab_core::canonical_record_bytes(&serde_json::to_value(&j).map_err(storage)?)? != raw
    {
        return Err(invalid("OLMo readback journal differs"));
    }
    let query = create::original(private, &j.query, 4096)?;
    let response = create::original(private, &j.response_frame, super::MAX_FRAME + 4)?;
    if let Some(p)=j.archive_proof.as_ref().or(j.paged_proof.as_ref()) {p.check(private,s,&query,&response,j.observed_monotonic_ns)?;}
    let (task, result, witness) = verify_protocol(s, &query, &response, j.observed_monotonic_ns,protocol)?;
    let result = selected_result(s, r, public, private, &task, result)?;
    if create::original(private, &j.result, 1024 * 1024)? != result
        || create::original(private, &j.witness, 1024)? != witness
    {
        return Err(invalid(
            "OLMo retained outputs differ from their provider frames",
        ));
    }
    Ok(ex::Evidence::Sandbox {
        evidence: core::Evidence::OlmoReadback {
            readback: olmo::Readback {
                stage: s.stage.clone(),
                consumption_sequence: s.sequence,
                sandbox_id: s.sandbox.clone(),
                task_id: task,
                result: j.result,
                witness: j.witness,
                journal: pin(&raw),
                query: j.query,
                response_frame: j.response_frame,
            },
        },
    })
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    public: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let s = source(
        r,
        private,
        archives,
        c.payload["attempt_id"].as_str().unwrap_or_default(),
    )?;
    ex::decide(
        c,
        r,
        &evidence(
            &s,
            r,
            public,
            private,
            c.payload["journal_sha256"].as_str().unwrap_or_default(),
        )?,
    )
}

#[cfg(target_os = "linux")]
impl Store {
    fn publish_collected_olmo_result(
        &self,
        s: &Source,
        receipt: crate::Receipt,
    ) -> Result<crate::Receipt, LabError> {
        if s.stage.role.numerical() {
            let id = olmo::stage_id(&s.stage.campaign_sha256, s.stage.role);
            let r = SqlReader(&self.connection);
            let readback: olmo::Readback = entity(&r, &format!("olmo_stage_readback:{id}"))?;
            if readback.stage != s.stage
                || receipt.outcome["result_sha256"] != readback.result.sha256
            {
                return Err(invalid("OLMo numerical result publication differs"));
            }
            lab_core::disclosure::require_disclosable(&r, &readback.result.sha256)?;
            // Publish only after the durable derived-source restrictions exist.
            // A repeated readback repairs a failure between commit and CAS copy.
            let original =
                create::original(&self.private_artifacts, &readback.result, 1024 * 1024)?;
            self.artifacts.put(&original).map_err(storage)?;
        }
        Ok(receipt)
    }
    pub fn read_olmo_probe_terminal(
        &mut self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
    ) -> Result<crate::Receipt, LabError> {
        self.read_olmo_terminal_selected(attempt,socket,None::<fn()->Result<u64,LabError>>,None)
    }

    /// One paused, manager-permitted collection. The callback sees no store, credentials or provider interface.
    pub fn read_paused_inspector_terminal_when(&mut self,attempt:&str,socket:&super::native_socket::OlmoProbeSocket,
        permit:impl FnOnce()->Result<u64,LabError>)->Result<crate::Receipt,LabError> {
        if socket.role()!=olmo::Role::Inspector {return Err(invalid("Inspector permit requires original inspector"));}
        self.read_olmo_terminal_selected(attempt,socket,Some(permit),None)
    }

    pub fn capture_paused_inspector_terminal(&mut self,attempt:&str,socket:&super::native_socket::OlmoProbeSocket,
        origin:&InspectorCaptureOrigin,permit:impl FnOnce()->Result<u64,LabError>)->Result<crate::Receipt,LabError>{
        if socket.role()!=olmo::Role::Inspector {return Err(invalid("Capture requires original inspector"));}
        self.read_olmo_terminal_selected(attempt,socket,Some(permit),Some(origin))
    }

    fn read_olmo_terminal_selected(&mut self,attempt:&str,socket:&super::native_socket::OlmoProbeSocket,
        permit:Option<impl FnOnce()->Result<u64,LabError>>,capture:Option<&InspectorCaptureOrigin>)->Result<crate::Receipt,LabError> {
        lab_core::validate_id(attempt)?;
        let reader = SqlReader(&self.connection);
        let s = source(
            &reader,
            &self.private_artifacts,
            &self.private_archives,
            attempt,
        )?;
        let command_id = format!(
            "olmo-readback-{}",
            sagrada_lab::sha256(s.stage.consumption_command_id.as_bytes())
        );

        if s.stage.role != socket.role()
            || (!s.stage.role.numerical() && s.stage.request_sha256 != socket.request_sha256())
            || s.generation != self.info()?.generation
            || if let Some(o)=capture {!o.eligible_for(&s,socket.config_sha256())}else{s.sender_sha!=socket.config_sha256()}
            || s.deployment_sha != socket.deployment_sha256()
        {
            return Err(invalid(
                "OLMo terminal observer was not enrolled for this effect",
            ));
        }
        if let Some(receipt) = self.receipt(&command_id)? {
            return self.publish_collected_olmo_result(&s, receipt);
        }
        let capture = if let Some(origin)=capture {
            origin.original_history(&self.private_artifacts,&s)?;
            let intent=capture_intent(&s,origin)?;
            inspector_capture::begin(&self.private_artifacts,&intent,origin)?;
            Some((intent,origin))
        } else {None};
        let until = if let Some(permit) = permit {
            Some(paused_sender_permit(||socket.check_current(),permit)?)
        } else {None};
        let before=super::monotonic_ns()?;
        if let Some(until)=until {
            let now=std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
                .map_err(|_|invalid("Invalid system collection time"))?.as_secs();
            if now.checked_add(15).is_none_or(|t|t>=until) {
                return Err(invalid("Inspector permit expired before read"));
            }
        }
        let deadline=before.saturating_add(15_000_000_000);
        let query = s.query(deadline)?;
        let (response, observed) = socket.read_once(&query, deadline)?;

        let mut proof=None;
        if let Some((intent,origin))=capture {
            let capsule=inspector_capture::publish(&self.private_artifacts,&intent,origin,socket.capture_peer(),
                until.ok_or_else(||invalid("Missing original capture permit"))?,&query,&response,observed)?;
            if origin.protocol()?>1 {proof=Some(PagedProof{origin:origin.clone(),capsule});}
        }
        self.finish_selected_olmo_readback(s,query,response,observed,proof)
    }

    fn finish_original_olmo_readback(&mut self,s:Source,query:Vec<u8>,response:Vec<u8>,observed:u64)->Result<crate::Receipt,LabError>{
        self.finish_selected_olmo_readback(s,query,response,observed,None)
    }

    fn finish_selected_olmo_readback(&mut self,s:Source,query:Vec<u8>,response:Vec<u8>,observed:u64,
        proof:Option<PagedProof>)->Result<crate::Receipt,LabError>{
        if let Some(p)=&proof {p.check(&self.private_artifacts,&s,&query,&response,observed)?;}
        let reader=SqlReader(&self.connection);
        let attempt=&s.stage.attempt_id;
        let command_id=format!("olmo-readback-{}",sagrada_lab::sha256(s.stage.consumption_command_id.as_bytes()));
        let protocol=match &proof{Some(p)=>p.origin.protocol()?,None=>1};
        let (task, result, witness) = verify_protocol(&s, &query, &response, observed,protocol)?;
        let result = selected_result(
            &s,
            &reader,
            &self.artifacts,
            &self.private_artifacts,
            &task,
            result,
        )?;
        let put = |raw: &[u8]| {
            self.private_artifacts
                .put(raw)
                .map_err(storage)
                .map(|obj| ObjectRef {
                    sha256: obj.sha256,
                    size_bytes: obj.bytes,
                })
        };
        let (paged_proof,archive_proof)=if protocol==3{(None,proof)}else{(proof,None)};
        let journal = Journal {
            schema:exchange_schema(protocol).into(), paged_proof,archive_proof,
            query: put(&query)?,
            response_frame: put(&response)?,
            observed_monotonic_ns: observed,
            witness: put(&witness)?,
            result: put(&result)?,
        };
        let journal = put(&lab_core::canonical_record_bytes(
            &serde_json::to_value(journal).map_err(storage)?,
        )?)?;
        let id = olmo::stage_id(&s.stage.campaign_sha256, s.stage.role);
        let c = Envelope {
            schema_version: 2,
            command_type: core::OLMO_READBACK.into(),
            command_id,
            expected_head: None,
            preconditions: BTreeMap::from([
                (format!("olmo_stage_use:{id}"), 1),
                (format!("olmo_stage_readback:{id}"), 0),
                (format!("native_checkpoint_create_observation:{attempt}"), 1),
            ]),
            payload: json!({"attempt_id":attempt,"journal_sha256":journal.sha256}),
        };
        let ev = evidence(
            &s,
            &reader,
            &self.artifacts,
            &self.private_artifacts,
            &journal.sha256,
        )?;
        let receipt = self.execute_bound(&c, None, None, Some(&ev))?;
        self.publish_collected_olmo_result(&s, receipt)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    fn encapsulate(n: u64, bytes: &[u8]) -> Vec<u8> {
        let mut raw = Vec::new();
        super::super::proto_bytes(&mut raw, n, bytes);
        raw
    }
    fn raw(b: &[u8]) -> Value {
        json!({"raw_base64":STANDARD.encode(b),"sha256":sagrada_lab::sha256(b),"size_bytes":b.len()})
    }
    fn op(name: &str, q: &[u8], body: &[u8]) -> Value {
        json!({"method":name,"request":raw(q),"rpc_entered":true,"response_size":body.len(),"response":raw(body)})
    }
    fn log(task: &str, fd: u8, b: &[u8], eof: bool) -> Value {
        let mut item = encapsulate(1, b);
        item.extend([0x40, fd]);
        let mut frame = encapsulate(1, task.as_bytes());
        frame.extend(encapsulate(2, &item));
        if eof {
            frame.extend([0x70, 1]);
        }
        let mut q = encapsulate(1, b"sb-fixture");
        q.extend([0x10, fd, 0x1d]);
        q.extend(5f32.to_le_bytes());
        json!({"request":raw(&q),"frames":[raw(&frame)]})
    }
    fn framed(v: &Value) -> Vec<u8> {
        let b = serde_json::to_vec(v).unwrap();
        let mut r = (b.len() as u32).to_be_bytes().to_vec();
        r.extend(b);
        r
    }
    fn witness() -> Vec<u8> {
        lab_core::canonical_record_bytes(
            &json!({"schema":"olmo-guest-identity/1","uids":[10001,10001,10001],
        "gids":[10001,10001,10001],"cap_eff":0,"no_new_privs":1,"groups":[]}),
        )
        .unwrap()
    }
    fn inspector() -> Vec<u8> {
        serde_json::to_vec(&json!({"schema":"olmo-worker-local-observation/1","training_started":false,"dispatch_authorized":false,
            "prospective":{"model":"allenai/OLMo-2-0425-1B","revision":"a1847dff35000b4271fa70afc5db10fd29fedbdf",
                "plan_sha256":olmo::PLAN,"writer_command_sha256":olmo::WRITER,"asset_manifest_sha256":MANIFEST,
                "cache_receipt_sha256":"11c684f3a9f6b38ff2c01aae97451ed197512ae4e883d04ecb25e267321d44be","updates":3,"checkpoint_updates":[2,3],
                "asset_files":7,"asset_bytes":5946844695u64},
            "gpu":{"device":"cuda:0","name":"NVIDIA L40S","free_bytes":44000000000u64,"total_bytes":48000000000u64,
                "native_bf16_profile":"single-process single-device CUDA BF16 with FP32 masters; no DDP"},
            "asset_mount":{"flat_asset_bytes_verified":true,"files":7,"manifest_sha256":MANIFEST,"asset_root":"/assets/olmo",
                "verified_payload_bytes":5946844695u64},
            "mounts":{"asset_root":{"path":"/assets/olmo","read_only":true},
                "scratch_root":{"path":"/scratch/olmo","read_only":false,"device":1,"free_bytes":80000000000u64},
                "publication_root":{"path":"/published/olmo","read_only":false,"device":1,"free_bytes":80000000000u64}}})).unwrap()
    }
    fn exchange() -> (Source, Vec<u8>, Value) {
        let token = "ti-generated";
        let reference=lab_core::canonical_record_bytes(&json!({"schema_version":1,"profile":"rust_modal_selected_client_v1",
            "endpoint":"https://api.modal.com","client_type":"CLIENT_TYPE_CLIENT","token_id":token})).unwrap();
        let s = Source {
            archive_reader_sha:None,paged_reader_sha:None,
            public_inspector: None,
            stage: olmo::StageUse {
                activation_id: "fixture".into(),
                campaign_sha256: "a".repeat(64),
                role: olmo::Role::Inspector,
                execution_id: "e".into(),
                attempt_id: "a".into(),
                worker_id: "w".into(),
                consumption_command_id: "start".into(),
                request_sha256: olmo::PROBE.into(),
            },
            sequence: 7,
            generation: "fixture".into(),
            deployment_sha: "d".repeat(64),
            sender_sha: "e".repeat(64),
            workspace: "ac-fixture".into(),
            name: "fixture".into(),
            client_reference: sagrada_lab::sha256(&reference),
            sandbox: "sb-fixture".into(),
            create_app: Some("ap-fixture".into()),
            create_sha: "c".repeat(64),
            gpu: "L40S".into(),
            publication_volume: "vo-fixture".into(),
        };
        let query = s.query(100).unwrap();
        let token = [
            encapsulate(1, token.as_bytes()),
            encapsulate(2, s.workspace.as_bytes()),
            encapsulate(3, s.name.as_bytes()),
            encapsulate(4, &encapsulate(1, b"us-fixture")),
        ]
        .concat();
        let v = json!({"schema":"olmo-native-readback-original/1","query_sha256":sagrada_lab::sha256(&query),"complete":true,
            "account":op("TokenInfoGet",b"",&token),"task":op("SandboxGetTaskId",&super::super::prepare_read("task",&s.sandbox).unwrap(),&encapsulate(1,b"ta-fixture")),
            "wait":op("SandboxWait",&super::super::prepare_read("status",&s.sandbox).unwrap(),b"\n\x02\x08\x01"),
            "stdout":log("ta-fixture",1,&inspector(),true),"stderr":log("ta-fixture",2,&witness(),true)});
        (s, query, v)
    }
    #[test]
    fn olmo_wait_binds_the_app_in_both_the_owned_create_and_enrolled_deployment() {
        let deployment = json!({"app_id":"ap-fixture","gpu":"A100-80GB"});
        let pin = sagrada_lab::sha256(&lab_core::canonical_record_bytes(&deployment).unwrap());
        let origin = |parts: &[Vec<u8>]| {
            let frame = json!({"prepared_proto_base64":STANDARD.encode(parts.concat())});
            json!({"frame_base64":STANDARD.encode(lab_core::canonical_record_bytes(&frame).unwrap())})
        };
        let app = encapsulate(1, b"ap-fixture");
        let create = origin(&[app.clone(), encapsulate(2, b"sandbox")]);
        assert_eq!(wait_create_app(&create, &deployment, &pin).as_deref(), Some("ap-fixture"));
        assert!(wait_create_app(&create, &deployment, &"0".repeat(64)).is_none());
        for other in [
            origin(&[encapsulate(1,b"ap-elsewhere")]),
            origin(&[app.clone(), app]),
            origin(&[encapsulate(2,b"ap-fixture")]),
            origin(&[vec![0x08,1]]),
            json!({"frame_base64":"!"}),
        ] {
            assert!(wait_create_app(&other, &deployment, &pin).is_none());
        }
    }

    #[test]
    fn olmo_terminal_accepts_an_extended_wait_only_from_the_original_app() {
        let (mut source, query, mut reply) = exchange();
        let result = encapsulate(1, b"\x08\x01\x2a\x00");
        let details = [result.clone(), encapsulate(2,b"ap-fixture")].concat();
        let wait = [result, encapsulate(2,&details)].concat();
        reply["wait"] = op("SandboxWait", &super::super::prepare_read("status",&source.sandbox).unwrap(), &wait);
        let wire = framed(&reply);
        let (_, bytes, guest) = verify(&source, &query, &wire, 90).unwrap();
        assert_eq!((bytes, guest), (inspector(), witness()));
        source.create_app = Some("ap-other".into());
        assert!(verify(&source, &query, &wire, 90).is_err());
        source.create_app = None;
        assert!(verify(&source, &query, &wire, 90).is_err());
    }

    #[test]
    fn fresh_task_observation_after_missing_id_still_requires_the_original_create() {
        let (mut original, _, fixture) = exchange();
        original.stage.role = olmo::Role::Writer;
        let request = super::super::prepare_read("task", &original.sandbox).unwrap();
        let reply = |query: &[u8], bytes: &[u8], ready| {
            framed(&json!({"schema":"olmo-native-task-original/1", "query_sha256":sagrada_lab::sha256(query),
                "account":fixture["account"], "task":op("SandboxGetTaskId", &request, bytes), "ready":ready}))
        };
        let first = task_query(&original, 100).unwrap();
        assert!(verify_task(&original, &first, &reply(&first, b"", false), 90).is_err());
        assert!(verify_task(&original, &first, &reply(&first, b"", true), 90).is_err());

        let next = task_query(&original, 200).unwrap();
        let task = encapsulate(1, b"ta-fixture");
        let response = reply(&next, &task, true);
        assert_eq!(verify_task(&original, &next, &response, 190).unwrap(), ("ta-fixture".into(), task));
        assert!(verify_task(&original, &first, &response, 90).is_err());
        assert!(verify_task(&original, &next, &response, 200).is_err());
        original.create_sha = "0".repeat(64);
        assert!(verify_task(&original, &next, &response, 190).is_err());
    }
    #[test]
    fn reader_workspace_observation_binds_the_native_role_and_attempt() {
        let (s, _, _) = exchange();
        let mut stage = s.stage;
        for role in [olmo::Role::ReadUpdate2, olmo::Role::ReadUpdate3] {
            stage.role = role;
            let record = |role: &str, execution: &str, attempt: &str| {
                lab_core::canonical_record_bytes(&json!({"schema":"olmo-reader-workspace/1",
                    "role":role,"execution_id":execution,"attempt_id":attempt})).unwrap()
            };
            let correct = record(role.label(), &stage.execution_id, &stage.attempt_id);
            let log = [correct.clone(), vec![10], witness()].concat();
            assert!(reader_workspace(&log, &stage).is_ok());
            for bad in [
                witness(),
                record("writer", &stage.execution_id, &stage.attempt_id),
                record(role.label(), "another-execution", &stage.attempt_id),
                record(role.label(), &stage.execution_id, "another-attempt"),
                [correct.clone(), vec![10], correct].concat(),
            ] {
                assert!(reader_workspace(&bad, &stage).is_err());
            }
            stage.role = olmo::Role::Writer;
            assert!(reader_workspace(&log, &stage).is_err());
            assert!(reader_workspace(&witness(), &stage).is_ok());
        }
    }
    #[test]
    fn public_inspector_receipt_reopens_without_current_admission_authority() {
        struct Rows(BTreeMap<String, lab_core::Entity>);
        impl StateReader for Rows {
            fn entity(&self, key: &str) -> Result<Option<lab_core::Entity>, LabError> {
                // Any current policy, activation or handoff lookup is unavailable.
                self.0.get(key).cloned().map(Some).ok_or_else(|| invalid("Current admission unavailable"))
            }
        }
        fn row(kind: &str, id: &str, data: Value) -> (String,lab_core::Entity) {
            let key=format!("{kind}:{id}");
            (key.clone(), lab_core::Entity {key,kind:kind.into(),version:1,data})
        }
        let ledger=lab_accounting::new_first_execution("e".into(),"a".into(),lab_accounting::Money::new(123).unwrap()).unwrap();
        let exec:ex::ExecutionData=serde_json::from_value(json!({"execution_id":"e","scope_id":"s","scope_sha256":"1".repeat(64),
            "plan_sha256":olmo::PLAN,"budget_id":"stage","specification_sha256":olmo::PROBE,"instrument_sha256":"2".repeat(64),
            "request_sha256":olmo::PROBE,"resource_class":"gpu","reservation_nano_usd":123,"first_attempt_id":"a",
            "current_attempt_id":"a","first_collection_id":null,"hard_conflict":false,"replication_of":null,"grant_bindings":[],"ledger":ledger})).unwrap();
        let admission=json!({"activation":{"handoff_id":"origin","activation_id":"original-release","current_version":1,
            "capability_id":"gpu","target_enrollment_sha256":"3".repeat(64),"source_fence_fingerprint_sha256":"4".repeat(64)},
            "effect":{"specification_sha256":exec.specification_sha256,"instrument_sha256":exec.instrument_sha256,
                "request_sha256":exec.request_sha256,"resource_class":"gpu","reservation_nano_usd":123,
                "effect":{"kind":"olmo","role":"inspector","request_bytes":256}}});
        let mut rows=Rows(BTreeMap::from([
            row("operational_execution","e",json!({"execution_id":"e","admitted":admission})),
            row("operational_scope","s",json!({"scope_id":"s","entries":{(olmo::PROBE):admission}})),
        ]));
        let profile=Some(core::NativeCreateProfile::OlmoPublicInspector);
        assert_eq!(receipt_admission(&rows,&exec,profile).unwrap().activation.activation_id,"original-release");
        assert!(receipt_admission(&rows,&exec,None).is_err());
        rows.0.get_mut("operational_scope:s").unwrap().data["entries"][olmo::PROBE]["activation"]["activation_id"]=json!("substituted");
        assert!(receipt_admission(&rows,&exec,profile).is_err());
    }

    #[test]
    fn public_inspector_create_requires_its_exact_ticket_and_owned_wire() {
        let (source, _, reply) = exchange();
        let sdk = include_bytes!("../fixtures/olmo_public_inspector_generated.protobuf");
        let (selected, mut ticket) = public_inspector::Selection::generated_create();
        let valid = |t: &Value, w: &[u8], proof: Option<&public_inspector::Selection>, workspace: &str, ack: &[u8]| {
            let inner = lab_core::canonical_record_bytes(&json!({"prepared_proto_base64":STANDARD.encode(w),
                "prepared_proto_sha256":sagrada_lab::sha256(w)})).unwrap();
            let request = lab_core::canonical_record_bytes(&json!({"schema":"olmo-gpu-probe-sidecar-request/1",
                "ticket":t,"frame_base64":STANDARD.encode(&inner)})).unwrap();
            let response = framed(&json!({"schema":"olmo-gpu-probe-create-original/1","phase":"create",
                "frame_sha256":sagrada_lab::sha256(&inner),"deployment_sha256":t["deployment_sha256"],
                "state":"created","reason":"created","sandbox_id":source.sandbox,"task_id":null,"provider_status":null,"exit_code":null,
                "account":reply["account"],"operation":op("SandboxCreate",w,ack)}));
            create::verify_bytes(&request,&response,workspace,&source.name,&source.client_reference,proof)
        };
        let ack = encapsulate(1, source.sandbox.as_bytes());
        assert!(sdk.len()>8192);
        assert_eq!(valid(&ticket,sdk,Some(&selected),&source.workspace,&ack).unwrap().sandbox_id,source.sandbox);
        assert!(valid(&ticket,sdk,None,&source.workspace,&ack).is_err());
        assert!(valid(&ticket,sdk,Some(&selected),"ac-another",&ack).is_err());
        assert!(valid(&ticket,sdk,Some(&selected),&source.workspace,&encapsulate(1,b"sb-other")).is_err());
        let mut changed = sdk.to_vec();
        changed[40] ^= 1;
        assert!(valid(&ticket,&changed,Some(&selected),&source.workspace,&ack).is_err());
        ticket["attempt_id"]=json!("another");
        assert!(valid(&ticket,sdk,Some(&selected),&source.workspace,&ack).is_err());
        ticket.as_object_mut().unwrap().remove("public_inspector_receipt");
        assert!(valid(&ticket,sdk,None,&source.workspace,&ack).is_err());
        assert!(valid(&ticket,b"original short wire",None,&source.workspace,&ack).is_ok());
    }

    #[test]
    fn public_inspector_receipt_is_selected_by_the_owned_create() {
        let (mut source, query, mut reply) = exchange();
        let mut report: Value = serde_json::from_str(include_str!("sandbox_olmo_public_inspector_fixture.json")).unwrap();
        let frame = |r: &mut Value, report: &Value| {
            r["stdout"] = log("ta-fixture", 1, &serde_json::to_vec(report).unwrap(), true);
            framed(r)
        };
        assert!(verify(&source, &query, &frame(&mut reply, &report), 90).is_err());
        source.public_inspector = Some(public_inspector::Selection::generated());
        let (_, bytes, _) = verify(&source, &query, &frame(&mut reply, &report), 90).unwrap();
        assert_eq!(lab_core::decode_record_json(&bytes).unwrap(), report);
        for (path, wrong) in [
            ("/workspaces/scratch/marker_sha256", json!("2".repeat(64))),
            ("/prospective/asset_manifest_sha256", json!("0".repeat(64))),
            ("/model_assets/verified_payload_bytes", json!(1)),
            ("/model_assets/file_vfs_readonly/tokenizer.json", Value::Null),
            ("/gpu/name", json!("NVIDIA H100")),
            ("/gpu/cuda", json!("12.4")),
            ("/gpu/package_versions/transformers", json!("5.1")),
            ("/gpu/free_bytes", json!(1)),
            ("/writer_storage_snapshot/0/tensor_floor_bytes", json!(1)),
            ("/external_mount_custody_verified", json!(true)),
            ("/model_write_test_performed", json!(true)),
            ("/actual_peak_memory_bytes", json!(0)),
        ] {
            let mut bad = report.clone();
            *bad.pointer_mut(path).unwrap() = wrong;
            assert!(verify(&source, &query, &frame(&mut reply, &bad), 90).is_err(), "{path}");
        }
        report["model_assets"]["root_vfs_readonly"] = json!(true);
        report["model_assets"]["file_vfs_readonly"]["tokenizer.json"] = json!(true);
        report["workspaces"]["publication"]["device"] = json!(2);
        report["writer_storage_snapshot"] = json!([
            {"roles":["scratch"],"free_bytes":80_000_000_001u64,"tensor_floor_bytes":35_879_749_680u64},
            {"roles":["publication"],"free_bytes":80_000_000_000u64,"tensor_floor_bytes":35_879_749_680u64}
        ]);
        assert!(verify(&source, &query, &frame(&mut reply, &report), 90).is_ok());
        report["workspaces"]["publication"]["device"] = json!(1);
        assert!(verify(&source, &query, &frame(&mut reply, &report), 90).is_err());
        reply["stdout"] = log("ta-fixture", 1, &inspector(), true);
        assert!(verify(&source, &query, &framed(&reply), 90).is_err());
    }

    #[test]
    fn incomplete_terminal_read_has_a_bounded_diagnostic_and_never_returns_a_proof() {
        let (source, query, complete) = exchange();
        let reason = |body: &Value, selected: &[u8], observed| {
            match verify(&source, selected, &framed(body), observed) {
                Err(LabError::Invalid(message)) => message,
                other => panic!("expected an invalid observation, got {other:?}"),
            }
        };
        let empty = json!({
            "schema":"olmo-native-readback-original/1","query_sha256":sagrada_lab::sha256(&query),
            "complete":false,"account":{},"task":{},"wait":{},"stderr":null,"stdout":null
        });
        assert_eq!(reason(&empty, &query, 99), "OLMo terminal observation incomplete: no account response recorded");
        let mut partial = empty.clone();
        partial["account"] = complete["account"].clone();
        partial["task"] = json!({"method":"SandboxGetTaskId","request":complete["task"]["request"],
            "response":null,"response_size":null,"rpc_entered":true});
        assert_eq!(reason(&partial, &query, 99), "OLMo terminal observation incomplete: no task response recorded");
        let mut stages = partial.clone();
        for (field, expected) in [
            ("task", "OLMo terminal observation incomplete: no wait response recorded"),
            ("wait", "OLMo terminal observation incomplete: no stderr stream recorded"),
            ("stderr", "OLMo terminal observation incomplete: no stdout stream recorded"),
            ("stdout", "OLMo terminal observation incomplete despite populated response fields"),
        ] {
            stages[field] = complete[field].clone();
            assert_eq!(reason(&stages, &query, 99), expected);
        }
        for phase in ["open_client","account","task","wait","stderr","stdout","sender_check","close_client","deadline"] {
            partial["failure_phase"] = json!(phase);
            assert_eq!(reason(&partial, &query, 99), format!("OLMo terminal observation incomplete during {phase}"));
        }
        let mut late = complete.clone();
        late["complete"] = json!(false);
        late["failure_phase"] = json!("close_client");
        assert_eq!(reason(&late, &query, 99), "OLMo terminal observation incomplete during close_client");
        assert_ne!(reason(&late, &query, 100), reason(&late, &query, 99));
        assert_ne!(reason(&late, &source.query(101).unwrap(), 99), reason(&late, &query, 99));

        let malformed = "Malformed OLMo terminal readback reply";
        for (key, value) in [("failure_phase", json!("secret-provider-message")), ("failure_phase", Value::Null),
            ("schema", json!("other")), ("query_sha256", json!("foreign")), ("complete", json!("false")),
            ("extra", json!("secret-provider-message")), ("account", json!("malformed")),
            ("task", complete["wait"].clone()), ("stdout", json!({"private":"secret-provider-message"}))] {
            let mut bad = partial.clone();
            bad[key] = value;
            assert_eq!(reason(&bad, &query, 99), malformed);
        }
        for field in ["complete","account","task","wait","stdout","stderr"] {
            let mut missing = partial.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert_eq!(reason(&missing, &query, 99), malformed);
        }
        let mut out_of_order = empty.clone();
        out_of_order["wait"] = complete["wait"].clone();
        assert_eq!(reason(&out_of_order, &query, 99), malformed);
        let duplicate_status = serde_json::to_string(&complete).unwrap()
            .replacen("\"complete\":true", "\"complete\":false,\"complete\":true", 1);
        let mut duplicate_frame = (duplicate_status.len() as u32).to_be_bytes().to_vec();
        duplicate_frame.extend_from_slice(duplicate_status.as_bytes());
        assert!(matches!(verify(&source, &query, &duplicate_frame, 99),
            Err(LabError::Invalid(message)) if message == malformed));
        let mut false_success = partial;
        false_success["complete"] = json!(true);
        assert_eq!(reason(&false_success, &query, 99), malformed);
        let mut mixed = complete.clone();
        mixed["failure_phase"] = json!("wait");
        assert_eq!(reason(&mixed, &query, 99), malformed);
        assert!(verify(&source, &query, &framed(&complete), 99).is_ok());
    }

    #[test]
    fn olmo_native_readback_checks_original_task_account_gpu_and_process() {
        let (mut s, q, v) = exchange();
        let checked = verify(&s, &q, &framed(&v), 99).unwrap();
        assert_eq!(checked, ("ta-fixture".into(), inspector(), witness()));
        assert!(verify(&s, &q, &framed(&v), 100).is_err());
        let mut bad = v.clone();
        bad["complete"] = json!(false);
        assert!(verify(&s, &q, &framed(&bad), 99).is_err());
        for stream in [
            log("ta-other", 2, &witness(), true),
            log("", 2, &witness(), true),
            log("ta-fixture", 2, &witness(), false),
            log("ta-fixture", 1, &witness(), true),
            log("ta-fixture", 2, b"root", true),
            log(
                "ta-fixture",
                2,
                &[witness(), vec![10], witness()].concat(),
                true,
            ),
        ] {
            let mut bad = v.clone();
            bad["stderr"] = stream;
            assert!(verify(&s, &q, &framed(&bad), 99).is_err());
        }
        let mut bad = v.clone();
        bad["wait"] = op(
            "SandboxWait",
            &super::super::prepare_read("status", &s.sandbox).unwrap(),
            b"\n\x02\x08\x03",
        );
        assert!(verify(&s, &q, &framed(&bad), 99).is_err());
        s.gpu = "H100".into();
        assert!(verify(&s, &q, &framed(&v), 99).is_err());
        s.gpu = "L40S".into();
        s.workspace = "ac-other".into();
        assert!(verify(&s, &q, &framed(&v), 99).is_err());
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TaskJournal {
    schema: String,
    query: ObjectRef,
    response_frame: ObjectRef,
    observed_monotonic_ns: u64,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TaskReply {
    schema: String,
    query_sha256: String,
    account: Operation,
    task: Operation,
    ready: bool,
}
fn task_query(s: &Source, deadline: u64) -> Result<Vec<u8>, LabError> {
    let mut q = lab_core::decode_record_json(&s.query(deadline)?)?;
    q["schema"] = json!("olmo-native-task-query/1");
    lab_core::canonical_record_bytes(&q)
}
fn verify_task(
    s: &Source,
    q: &[u8],
    f: &[u8],
    observed: u64,
) -> Result<(String, Vec<u8>), LabError> {
    let (h, b) = f
        .split_at_checked(4)
        .ok_or_else(|| invalid("OLMo task framing missing"))?;
    if b.len() != u32::from_be_bytes(h.try_into().unwrap()) as usize {
        return Err(invalid("OLMo task original framing or journal differs"));
    }
    let answer: TaskReply = serde_json::from_slice(b).map_err(storage)?;
    let query = lab_core::decode_record_json(q)?;
    let deadline = query["deadline_monotonic_ns"]
        .as_u64()
        .ok_or_else(|| invalid("OLMo task deadline absent"))?;
    if !answer.ready
        || answer.schema != "olmo-native-task-original/1"
        || answer.query_sha256 != sagrada_lab::sha256(q)
        || observed == 0
        || observed >= deadline
        || q != task_query(s, deadline)?
    {
        return Err(invalid("OLMo native task unavailable or late"));
    }
    let identity = create::rpc_response(&answer.account, "TokenInfoGet", b"", 256 * 1024)?;
    let (token, w, name) = stdout::token_identity(&identity)?;
    let selected = lab_core::canonical_record_bytes(
        &json!({"schema_version":1,"profile":"rust_modal_selected_client_v1","endpoint":"https://api.modal.com",
        "client_type":"CLIENT_TYPE_CLIENT","token_id":token}),
    )?;
    if w != s.workspace || name != s.name || sagrada_lab::sha256(&selected) != s.client_reference {
        return Err(invalid("OLMo task account differs"));
    }
    let task = create::rpc_response(
        &answer.task,
        "SandboxGetTaskId",
        &super::prepare_read("task", &s.sandbox)?,
        8192,
    )?;
    let task_id = stdout::terminal_task(&task)?;
    let mut create_wire = Vec::new();
    super::proto_bytes(&mut create_wire, 1, s.sandbox.as_bytes());
    stdout::verify_bootstrap_target(
        &lab_core::worker_gate::SandboxIdentityV1 {
            sandbox_id: s.sandbox.clone(),
            task_id: task_id.clone(),
        },
        &create_wire,
        &task,
    )?;
    Ok((task_id, task))
}
fn proof_task(
    s: &Source,
    private: &ArtifactStore,
    pin_sha: &str,
) -> Result<ex::Evidence, LabError> {
    let raw = private.read(pin_sha).map_err(storage)?;
    if raw.is_empty() || raw.len() > 4096 {
        return Err(invalid("OLMo task journal size differs"));
    }
    let j: TaskJournal = serde_json::from_slice(&raw).map_err(storage)?;
    let q = create::original(private, &j.query, 4096)?;
    let f = create::original(private, &j.response_frame, 512 * 1024)?;
    if j.schema != "olmo-native-task-exchange/1"
        || lab_core::canonical_record_bytes(&serde_json::to_value(&j).map_err(storage)?)? != raw
    {
        return Err(invalid("OLMo task journal identity differs"));
    }
    let (task_id, task) = verify_task(s, &q, &f, j.observed_monotonic_ns)?;
    Ok(ex::Evidence::Sandbox {
        evidence: core::Evidence::OlmoTask {
            task: olmo::NativeTask {
                stage: s.stage.clone(),
                consumption_sequence: s.sequence,
                sandbox_id: s.sandbox.clone(),
                task_id,
                create_reply_sha256: s.create_sha.clone(),
                task_reply_sha256: sagrada_lab::sha256(&task),
                query: j.query,
                response_frame: j.response_frame,
                journal: pin(&raw),
            },
        },
    })
}
pub(crate) fn replay_task(
    c: &Envelope,
    r: &impl StateReader,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let s = source(
        r,
        private,
        archives,
        c.payload["attempt_id"].as_str().unwrap_or_default(),
    )?;
    ex::decide(
        c,
        r,
        &proof_task(
            &s,
            private,
            c.payload["journal_sha256"].as_str().unwrap_or_default(),
        )?,
    )
}
#[cfg(target_os = "linux")]
impl Store {
    pub fn observe_olmo_numerical_task(
        &mut self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
    ) -> Result<crate::Receipt, LabError> {
        lab_core::validate_id(attempt)?;
        let r = SqlReader(&self.connection);
        let s = source(&r, &self.private_artifacts, &self.private_archives, attempt)?;
        let cid = format!(
            "olmo-task-{}",
            sagrada_lab::sha256(s.stage.consumption_command_id.as_bytes())
        );
        if let Some(old) = self.receipt(&cid)? {
            return Ok(old);
        }
        if !matches!(
            s.stage.role,
            olmo::Role::Writer | olmo::Role::ReadUpdate2 | olmo::Role::ReadUpdate3
        ) || socket.role() != s.stage.role
            || socket.config_sha256() != s.sender_sha
            || socket.deployment_sha256() != s.deployment_sha
            || self.info()?.generation != s.generation
        {
            return Err(invalid("OLMo numerical task receiver not enrolled"));
        }
        let deadline = super::monotonic_ns()?.saturating_add(10_000_000_000);
        let query = task_query(&s, deadline)?;
        let (frame, observed) = socket.read_once(&query, deadline)?;
        verify_task(&s, &query, &frame, observed)?;
        let put = |raw: &[u8]| {
            self.private_artifacts
                .put(raw)
                .map_err(storage)
                .map(|a| ObjectRef {
                    sha256: a.sha256,
                    size_bytes: a.bytes,
                })
        };
        let journal = TaskJournal {
            schema: "olmo-native-task-exchange/1".into(),
            query: put(&query)?,
            response_frame: put(&frame)?,
            observed_monotonic_ns: observed,
        };
        let pin = put(&lab_core::canonical_record_bytes(
            &serde_json::to_value(journal).map_err(storage)?,
        )?)?;
        let e = proof_task(&s, &self.private_artifacts, &pin.sha256)?;
        let stage = olmo::stage_id(&s.stage.campaign_sha256, s.stage.role);
        let c = Envelope {
            schema_version: 2,
            command_type: core::OLMO_TASK.into(),
            command_id: cid,
            expected_head: None,
            preconditions: BTreeMap::from([
                (format!("olmo_stage_use:{stage}"), 1),
                (format!("native_checkpoint_create_observation:{attempt}"), 1),
                (format!("olmo_native_task:{attempt}"), 0),
            ]),
            payload: json!({"attempt_id":attempt,"journal_sha256":pin.sha256}),
        };
        self.execute_bound(&c, None, None, Some(&e))
    }
}

#[cfg(target_os="linux")]
fn paused_sender_permit(check:impl Fn()->Result<(),LabError>,permit:impl FnOnce()->Result<u64,LabError>)->Result<u64,LabError>{
    check()?;
    let end=permit()?;
    check()?;
    Ok(end)
}

#[test]
#[cfg(target_os="linux")]
fn ready_collection_replaced_sender_cannot_read() {
    use std::cell::Cell;
    for (fail,expected_wait,expected_send) in [(0,true,true),(1,false,false),(2,true,false)] {
        let checks=Cell::new(0);
        let waiting=Cell::new(false);
        let result=paused_sender_permit(||{
            checks.set(checks.get()+1);
            if checks.get()==fail {Err(invalid("Stale test process"))} else {Ok(())}
        },||{waiting.set(true);Ok(100)});
        assert_eq!(waiting.get(),expected_wait);assert_eq!(result.is_ok(),expected_send);
    }
}

include!("sandbox_olmo_capture.rs");

#[path="sandbox_olmo_paged_wire.rs"] mod paged_wire;
include!("sandbox_olmo_paged_origin.rs");
#[cfg(test)] mod paged_tests { include!("sandbox_olmo_paged_tests.rs"); }

#[path="sandbox_olmo_archive_wire.rs"] mod archive_wire;
include!("sandbox_olmo_archive_origin.rs");
#[cfg(test)] mod archive_tests {include!("sandbox_olmo_archive_tests.rs");}
