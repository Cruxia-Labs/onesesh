//! Ledger indexing and replay of a private native create exchange.
use super::Operation;
use crate::modal_sidecar::IoOutcome;
use crate::{storage, Receipt, SqlReader, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::{ArtifactRef, ArtifactStore};
use lab_core::{
    execution as ex, remote::ObjectRef, sandbox as core, Envelope, LabError, StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;

pub(crate) const MAX_FRAME: usize = 3 * 1024 * 1024;
const MAX_OPERATION: usize = 256 * 1024;

/// The provider bytes agree with the owned exchange. This does not enroll a
/// receiver or confer task-read authority.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedCreateBytes {
    pub sandbox_id: String,
    pub response_sha256: String,
}

/// Exact task lookup parameters derived from a retained create. A native
/// runtime still needs to qualify its installed peer and the provider phase
/// before invoking a lookup.
#[derive(Debug, PartialEq, Eq)]
pub struct NativeTaskPreview {
    pub attempt_id: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub sandbox_id: String,
    pub create_reply_sha256: String,
    pub prepared: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateReply {
    schema: String,
    phase: String,
    frame_sha256: String,
    deployment_sha256: String,
    state: String,
    reason: String,
    sandbox_id: String,
    task_id: Option<String>,
    provider_status: Option<i64>,
    exit_code: Option<i64>,
    account: Operation,
    operation: Operation,
}

pub(super) fn rpc_response(
    operation: &Operation,
    expected_method: &str,
    expected_request: &[u8],
    maximum: usize,
) -> Result<Vec<u8>, LabError> {
    if !operation.rpc_entered
        || operation.method != expected_method
        || operation.request.bytes(expected_request.len())? != expected_request
    {
        return Err(invalid("Native RPC did not carry the selected request"));
    }
    let reply = operation
        .response
        .as_ref()
        .ok_or_else(|| invalid("Native RPC response absent"))?
        .bytes(maximum)?;
    if reply.is_empty() || operation.response_size != Some(reply.len() as u64) {
        return Err(invalid("Native RPC response size differs"));
    }
    Ok(reply)
}

fn profiles(outer: &Value) -> Option<(&'static str,&'static str)> {
    match outer["schema"].as_str()? {
        "native-checkpoint-sidecar-request/1" => Some(("native-checkpoint-phase-original/1","native-checkpoint-create-exchange/2")),
        "olmo-gpu-numerical-sidecar-request/1" if matches!(outer["ticket"]["role"].as_str(),Some("writer"|"read_update2"|"read_update3"))
            => Some(("olmo-gpu-numerical-create-original/1","olmo-gpu-numerical-create-exchange/1")),
        "olmo-gpu-probe-sidecar-request/1" if outer["ticket"]["request_sha256"].as_str().is_some_and(super::olmo_probe::fixed_request)
            => Some(("olmo-gpu-probe-create-original/1","olmo-gpu-probe-create-exchange/1")),
        _ => None
    }
}

/// Preserve the complete SandboxCreate ACK. The extended OLMo response contains
/// the enrolled sandbox ID followed by one record naming the app from its own request.
pub(super) fn olmo_create_identity<'a>(ack: &'a [u8], app: &str) -> Result<&'a str, LabError> {
    use super::stdout::{field, Field};
    if ack.is_empty() || ack.len() > 8192 {
        return Err(invalid("OLMo create response size differs"));
    }
    let mut remaining = ack;
    if !matches!(field(&mut remaining)?, (1, Field::Bytes(_))) {
        return Err(invalid("Missing OLMo create sandbox ID"));
    }
    let sandbox = super::stdout::create_identity(&ack[..ack.len() - remaining.len()])?;
    if !remaining.is_empty() {
        let (2, Field::Bytes(mut app_record)) = field(&mut remaining)? else {
            return Err(invalid("Unexpected OLMo create metadata"));
        };
        let (2, Field::Bytes(observed_app)) = field(&mut app_record)? else {
            return Err(invalid("Missing OLMo create app"));
        };
        if !remaining.is_empty() || !app_record.is_empty() || observed_app != app.as_bytes() {
            return Err(invalid("OLMo create metadata differs from the enrolled app"));
        }
    }
    Ok(sandbox)
}

pub(super) fn verify_bytes(
    request: &[u8],
    response: &[u8],
    workspace: &str,
    workspace_name: &str,
    client_reference: &str,
    inspector: Option<&super::olmo_readback::public_inspector::Selection>,
) -> Result<VerifiedCreateBytes, LabError> {
    verify_enrolled_bytes(request, response, workspace, workspace_name, client_reference, inspector, None)
}

pub(super) fn verify_enrolled_bytes(
    request: &[u8],
    response: &[u8],
    workspace: &str,
    workspace_name: &str,
    client_reference: &str,
    inspector: Option<&super::olmo_readback::public_inspector::Selection>,
    create_app: Option<&str>,
) -> Result<VerifiedCreateBytes, LabError> {
    verify_staged_or_enrolled(request,response,workspace,workspace_name,client_reference,inspector,create_app,None)
}

pub(super) fn verify_staged_or_enrolled(request:&[u8],response:&[u8],workspace:&str,workspace_name:&str,
    client_reference:&str,inspector:Option<&super::olmo_readback::public_inspector::Selection>,create_app:Option<&str>,
    staged:Option<&[u8]>)->Result<VerifiedCreateBytes,LabError>{
    lab_core::validate_digest(client_reference)?;
    let (header, body) = response
        .split_at_checked(4)
        .ok_or_else(|| invalid("Native create reply header missing"))?;
    if body.is_empty()
        || body.len() > MAX_FRAME
        || u32::from_be_bytes(header.try_into().unwrap()) as usize != body.len()
    {
        return Err(invalid("Native create reply frame differs"));
    }
    let reply: CreateReply = serde_json::from_slice(body).map_err(storage)?;
    let outer: Value = serde_json::from_slice(request).map_err(storage)?;
    let decode = |value: &Value| {
        STANDARD
            .decode(value.as_str().unwrap_or_default())
            .map_err(storage)
    };
    let frame = decode(&outer["frame_base64"])?;
    let inner: Value = serde_json::from_slice(&frame).map_err(storage)?;
    let wire = decode(&inner["prepared_proto_base64"])?;
    let marked = super::olmo_probe::public_inspector::Contract::from_ticket(&outer["ticket"])?.is_some();
    if outer["ticket"].get("staged_transport_sha256").is_some()!=staged.is_some()
        || (staged.is_some() && marked) { return Err(invalid("Different staged verifier or custody ticket")); }
    if marked != inspector.is_some() || (marked && outer["schema"] != "olmo-gpu-probe-sidecar-request/1") {
        return Err(invalid("Native create does not match the selected receipt verifier"));
    }
    if profiles(&outer).is_none_or(|(profile,_)| reply.schema != profile)
        || reply.phase != "create"
        || reply.frame_sha256 != sagrada_lab::sha256(&frame)
        || outer["ticket"]["deployment_sha256"] != reply.deployment_sha256
        || inner["prepared_proto_sha256"] != sagrada_lab::sha256(&wire)
        || wire.is_empty()
        || match inspector { Some(selected) => !selected.accepts_create(&outer["ticket"], &wire)?, None => match staged {Some(owned)=>owned!=wire.as_slice() || wire.len()>super::staged_transport::WIRE_LIMIT,None=>wire.len()>8192} }
        || reply.state != "created"
        || reply.reason != "created"
        || reply.task_id.is_some()
        || reply.provider_status.is_some()
        || reply.exit_code.is_some()
    {
        return Err(invalid(
            "Native create reply differs from the owned exchange",
        ));
    }
    let account = rpc_response(&reply.account, "TokenInfoGet", b"", MAX_OPERATION)?;
    let (token, actual_workspace, actual_name) = super::stdout::token_identity(&account)?;
    if actual_workspace != workspace
        || actual_name != workspace_name
        || token.len() > 512
        || !token.bytes().all(|byte| byte.is_ascii_graphic())
    {
        return Err(invalid("Native create account differs"));
    }
    let selected = lab_core::canonical_record_bytes(&json!({
        "schema_version":1,"profile":"rust_modal_selected_client_v1",
        "endpoint":"https://api.modal.com","client_type":"CLIENT_TYPE_CLIENT","token_id":token,
    }))?;
    if sagrada_lab::sha256(&selected) != client_reference {
        return Err(invalid("Native create client reference differs"));
    }
    let ack = rpc_response(&reply.operation, "SandboxCreate", &wire, 8192)?;
    let create_id = match create_app {
        Some(app) if matches!(outer["schema"].as_str(), Some("olmo-gpu-probe-sidecar-request/1" | "olmo-gpu-numerical-sidecar-request/1")) =>
            olmo_create_identity(&ack, app)?,
        Some(_) => return Err(invalid("Unexpected app-bound create profile")),
        None => super::stdout::create_identity(&ack)?,
    };
    if create_id != reply.sandbox_id {
        return Err(invalid(
            "Native create sandbox identity differs from its protobuf",
        ));
    }
    Ok(VerifiedCreateBytes {
        sandbox_id: reply.sandbox_id,
        response_sha256: sagrada_lab::sha256(&ack),
    })
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Journal {
    pub schema: String,
    pub request: ArtifactRef,
    pub response_frame: Option<ArtifactRef>,
    pub sent_bytes: usize,
    pub io_outcome: IoOutcome,
    pub observed_monotonic_ns: Option<u64>,
    pub attempt_id: String,
    pub consumption_sequence: u64,
}

fn invalid(reason: &str) -> LabError {
    LabError::Invalid(reason.into())
}

fn reference(value: &ArtifactRef) -> ObjectRef {
    ObjectRef {
        sha256: value.sha256.clone(),
        size_bytes: value.bytes,
    }
}

pub(super) fn original(private: &ArtifactStore, pin: &ObjectRef, max: usize) -> Result<Vec<u8>, LabError> {
    if pin.size_bytes == 0 || pin.size_bytes > max as u64 {
        return Err(invalid("Native create original size outside bound"));
    }
    let bytes = private.read(&pin.sha256).map_err(storage)?;
    if bytes.len() as u64 != pin.size_bytes {
        return Err(invalid("Native create original size differs"));
    }
    Ok(bytes)
}

pub(super) fn response_matches(request: &[u8], response: &[u8], observed: Option<u64>) -> bool {
    fn checked(request: &[u8], response: &[u8], observed: u64) -> Option<bool> {
        let outer: Value = serde_json::from_slice(request).ok()?;
        let frame = STANDARD.decode(outer["frame_base64"].as_str()?).ok()?;
        let inner: Value = serde_json::from_slice(&frame).ok()?;
        let header: [u8; 4] = response.get(..4)?.try_into().ok()?;
        let body = response.get(4..)?;
        let reply: Value = serde_json::from_slice(body).ok()?;
        Some(
            observed != 0
                && observed < inner["deadline_monotonic_ns"].as_u64()?
                && body.len() == u32::from_be_bytes(header) as usize
                && !body.is_empty()
                && body.len() <= MAX_FRAME
                && reply["schema"] == profiles(&outer)?.0
                && reply["phase"] == "create"
                && reply["frame_sha256"] == sagrada_lab::sha256(&frame)
                && reply["deployment_sha256"] == outer["ticket"]["deployment_sha256"],
        )
    }
    observed
        .and_then(|time| checked(request, response, time))
        .unwrap_or(false)
}

fn evidence(
    private: &ArtifactStore,
    custody: &core::NativeCreateCustody,
    journal_sha: &str,
) -> Result<ex::Evidence, LabError> {
    let raw = private.read(journal_sha).map_err(storage)?;
    if !(1..=16 * 1024).contains(&raw.len()) {
        return Err(invalid("Native create exchange journal size outside bound"));
    }
    let journal: Journal = serde_json::from_slice(&raw).map_err(storage)?;
    let canonical =
        lab_core::canonical_record_bytes(&serde_json::to_value(&journal).map_err(storage)?)?;
    let request = original(private, &custody.request,super::MAX_OLMO_CREATE_CUSTODY)?;
    let outer: Value = serde_json::from_slice(&request).map_err(storage)?;
    if raw != canonical
        || profiles(&outer).is_none_or(|(_,profile)| journal.schema != profile)
        || journal.attempt_id != custody.attempt_id
        || journal.consumption_sequence != custody.consumption_sequence
        || reference(&journal.request) != custody.request
    {
        return Err(invalid(
            "Native create exchange journal differs from custody",
        ));
    }
    let response_frame = journal.response_frame.as_ref().map(reference);
    let response = response_frame
        .as_ref()
        .map(|pin| original(private, pin, MAX_FRAME + 5))
        .transpose()?;
    let total = request.len() + 4;
    let counts_match = match journal.io_outcome {
        IoOutcome::ConnectFailed | IoOutcome::PeerRefused => {
            journal.sent_bytes == 0 && response.is_none()
        }
        IoOutcome::WriteIncomplete => journal.sent_bytes < total && response.is_none(),
        IoOutcome::ResponseComplete => {
            journal.sent_bytes == total
                && response.as_ref().is_some_and(|bytes| {
                    let Some(header) = bytes.get(..4).and_then(|v| <[u8; 4]>::try_from(v).ok())
                    else {
                        return false;
                    };
                    let size = u32::from_be_bytes(header) as usize;
                    (1..=MAX_FRAME).contains(&size) && bytes.len() == size + 4
                })
        }
        _ => journal.sent_bytes == total,
    };
    if !counts_match {
        return Err(invalid("Native create exchange byte counts differ"));
    }
    let response_bound = journal.io_outcome == IoOutcome::ResponseComplete
        && response
            .as_ref()
            .is_some_and(|bytes| response_matches(&request, bytes, journal.observed_monotonic_ns));
    Ok(ex::Evidence::Sandbox {
        evidence: core::Evidence::NativeCreateObservation {
            observation: core::NativeCreateObservation {
                attempt_id: custody.attempt_id.clone(),
                consumption_sequence: custody.consumption_sequence,
                request: custody.request.clone(),
                journal: ObjectRef {
                    sha256: journal_sha.into(),
                    size_bytes: raw.len() as u64,
                },
                response_frame,
                response_bound,
            },
        },
    })
}

fn custody(
    reader: &impl StateReader,
    attempt: &str,
) -> Result<(lab_core::Entity, core::NativeCreateCustody), LabError> {
    let row = reader
        .entity(&format!("native_checkpoint_create_custody:{attempt}"))?
        .ok_or_else(|| invalid("Native create request custody missing"))?;
    let request = serde_json::from_value(row.data.clone()).map_err(storage)?;
    Ok((row, request))
}

impl Store {
    pub fn preview_native_checkpoint_task(
        &self,
        attempt: &str,
        workspace_name: &str,
        client_reference: &str,
    ) -> Result<NativeTaskPreview, LabError> {
        let verified =
            self.verify_native_create_bytes(attempt, workspace_name, client_reference)?;
        let reader = SqlReader(&self.connection);
        let (_, original) = custody(&reader, attempt)?;
        let (_, current) = ex::attempt(&reader, attempt)?;
        let (_, execution) = ex::execution(&reader, &current.execution_id)?;
        if current.status != ex::AttemptStatus::StartConsumed
            || current.consumption_command_id.as_ref() != Some(&original.consumption_command_id)
            || execution.current_attempt_id != attempt
            || execution.hard_conflict
            || execution.ledger.nominal_reservation() != execution.reservation_nano_usd
        {
            return Err(invalid(
                "Native task preview does not match the unresolved start",
            ));
        }
        let prepared = super::prepare_read("task", &verified.sandbox_id)?;
        Ok(NativeTaskPreview {
            attempt_id: original.attempt_id,
            consumption_command_id: original.consumption_command_id,
            consumption_sequence: original.consumption_sequence,
            sandbox_id: verified.sandbox_id,
            create_reply_sha256: verified.response_sha256,
            prepared,
        })
    }

    pub fn verify_native_create_bytes(
        &self,
        attempt: &str,
        workspace_name: &str,
        client_reference: &str,
    ) -> Result<VerifiedCreateBytes, LabError> {
        lab_core::validate_id(attempt)?;
        let reader = SqlReader(&self.connection);
        let (_, original_custody) = custody(&reader, attempt)?;
        let observation = reader
            .entity(&format!("native_checkpoint_create_observation:{attempt}"))?
            .ok_or_else(|| invalid("Native create observation missing"))?;
        let retained: core::NativeCreateObservation =
            serde_json::from_value(observation.data).map_err(storage)?;
        let ex::Evidence::Sandbox {
            evidence:
                core::Evidence::NativeCreateObservation {
                    observation: verified,
                },
        } = evidence(
            &self.private_artifacts,
            &original_custody,
            &retained.journal.sha256,
        )?
        else {
            return Err(invalid("Native create observation kind differs"));
        };
        if verified != retained || !verified.response_bound {
            return Err(invalid("Native create reply was not bound on time"));
        }
        if original_custody.receipt_profile == Some(core::NativeCreateProfile::OlmoStagedRole) {
            return super::olmo_readback::verified_staged_role_create(&reader,&self.private_artifacts,&self.private_archives,
                attempt,workspace_name,client_reference);
        }
        if original_custody.receipt_profile == Some(core::NativeCreateProfile::OlmoPublicInspector) {
            return super::olmo_readback::verified_public_inspector_create(&reader, &self.private_artifacts,
                &self.private_archives, attempt, workspace_name, client_reference);
        }
        let request = original(
            &self.private_artifacts,
            &original_custody.request,
            16 * 1024,
        )?;
        let outer: Value = serde_json::from_slice(&request).map_err(storage)?;
        let digest = outer["ticket"]["deployment_sha256"]
            .as_str()
            .ok_or_else(|| invalid("Native deployment missing"))?;
        let deployment: Value =
            serde_json::from_slice(&self.artifacts.read(digest).map_err(storage)?)
                .map_err(storage)?;
        let workspace = deployment["workspace_id"]
            .as_str()
            .ok_or_else(|| invalid("Native workspace missing"))?;
        let frame = verified
            .response_frame
            .ok_or_else(|| invalid("Native create reply missing"))?;
        let response = original(&self.private_artifacts, &frame, MAX_FRAME + 5)?;
        verify_bytes(
            &request,
            &response,
            workspace,
            workspace_name,
            client_reference,
            None,
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn retain_native_create_observation(
        &mut self,
        attempt: &str,
        artifact: &ArtifactRef,
    ) -> Result<Receipt, LabError> {
        let reader = SqlReader(&self.connection);
        let (row, custody) = custody(&reader, attempt)?;
        let evidence = evidence(&self.private_artifacts, &custody, &artifact.sha256)?;
        let command = Envelope {
            schema_version: 2,
            command_type: core::NATIVE_CREATE_OBSERVE.into(),
            command_id: format!(
                "native-create-observe-{}",
                sagrada_lab::sha256(custody.consumption_command_id.as_bytes())
            ),
            expected_head: None,
            preconditions: BTreeMap::from([
                (row.key, row.version),
                (format!("native_checkpoint_create_observation:{attempt}"), 0),
            ]),
            payload: json!({"attempt_id":attempt,"journal_sha256":artifact.sha256}),
        };
        self.execute_bound(&command, None, None, Some(&evidence))
    }
}

pub(crate) fn replay(
    command: &Envelope,
    reader: &impl StateReader,
    private: &ArtifactStore,
) -> Result<lab_core::Transition, LabError> {
    core::validate(command)?;
    let attempt = command.payload["attempt_id"]
        .as_str()
        .ok_or_else(|| invalid("Native attempt missing"))?;
    let journal = command.payload["journal_sha256"]
        .as_str()
        .ok_or_else(|| invalid("Native journal missing"))?;
    let (_, custody) = custody(reader, attempt)?;
    ex::decide(command, reader, &evidence(private, &custody, journal)?)
}

#[cfg(test)]
mod olmo_create_ack_tests {
    use super::{olmo_create_identity, super::stdout::create_identity};
    const APP: &str = "ap-pcH2icmrbpDyehSFPv7l41";
    const ID: &str = "sb-bzV9ENKaE8nQsvo3MVW5BV";
    fn item(n: u8, bytes: &[u8]) -> Vec<u8> {
        assert!(bytes.len() < 128);
        [&[n << 3 | 2, bytes.len() as u8], bytes].concat()
    }

    #[test]
    fn extended_olmo_create_binds_original_sandbox_and_app() {
        let old = item(1, ID.as_bytes());
        let app = item(2, APP.as_bytes());
        let metadata = item(2, &app);
        let extended = [old.clone(), metadata.clone()].concat();
        assert_eq!(create_identity(&old).unwrap(), ID);
        assert_eq!(olmo_create_identity(&old, APP).unwrap(), ID);
        assert!(create_identity(&extended).is_err());
        assert_eq!(olmo_create_identity(&extended, APP).unwrap(), ID);
        assert!(olmo_create_identity(&extended, "ap-other").is_err());
        for invalid in [
            metadata.clone(), [old.clone(), old.clone()].concat(),
            [extended.clone(), metadata.clone()].concat(),
            [old.clone(), item(2, &[app.clone(), app].concat())].concat(),
            [old.clone(), item(2, &item(1, APP.as_bytes()))].concat(),
            [old.clone(), vec![0x10, 1]].concat(), [extended.clone(), vec![0x18, 1]].concat(),
            [item(1, b"wrong"), metadata].concat(), [extended, vec![0; 8192]].concat(),
        ] {
            assert!(olmo_create_identity(&invalid, APP).is_err());
        }
    }
}
