//! Native preparation for a single original OLMo GPU inspection, with no provider I/O.
use super::{invalid, proto_bytes, varint};
use crate::{storage, SqlReader, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{
    execution as ex, science, validate_digest, validate_id, Envelope, LabError, StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

#[path = "olmo_inspector_request.rs"]
pub(crate) mod public_inspector;

const PLAN: &str = "970de8204654e52eb6d5873a200b0524b2778abf3ed8d3d8a6f6998c4f21f746";
const WRITER: &str = "e2d58baaba67abe89f3c73d96a76bc3bbb4abeb8c573e4a5a21b11a9b771492d";
const MANIFEST: &str = "1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf";
const CACHE: &str = "11c684f3a9f6b38ff2c01aae97451ed197512ae4e883d04ecb25e267321d44be";
const CHECK: &str = "16f5265288942519380b864a762383aa72b8b8f7d215b7412c9df95b540c13dc";
pub(crate) const REQUEST_SHA256: &str =
    "450f3416298f79e50b66a90ae959a6898ddfabbcb8154faa36c0102ecabf7e6d";

pub(crate) fn fixed_request(pin: &str) -> bool {
    matches!(pin, lab_core::olmo::PROBE | lab_core::olmo::PARENT)
}
pub(crate) fn start_prefix(pin: &str) -> Result<&'static str, LabError> {
    match pin {
        lab_core::olmo::PROBE => Ok("olmo-probe-start-"),
        lab_core::olmo::PARENT => Ok("olmo-parent-start-"),
        _ => Err(invalid("Unknown fixed OLMo request")),
    }
}
fn hash(value: &Value) -> Result<String, LabError> {
    Ok(sagrada_lab::sha256(&lab_core::canonical_record_bytes(
        value,
    )?))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Volumes {
    assets: String,
    scratch: String,
    publication: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Deployment {
    schema: String,
    #[serde(default)]
    staged_transport_sha256: Option<String>,
    request_sha256: String,
    workspace_id: String,
    app_id: String,
    image_id: String,
    image_manifest_sha256: String,
    worker_release_sha256: String,
    volumes: Volumes,
    gpu: String,
    cpu_milli: u64,
    memory_mib: u64,
    timeout_seconds: u64,
    reservation_nano_usd: u64,
}

pub(crate) fn find_fixed_role(
    inputs: &ex::Inputs,
    artifacts: &lab_artifacts::ArtifactStore,
    raw: &[u8],
) -> Result<Option<lab_core::olmo::Role>, LabError> {
    use lab_core::olmo::{Role, PARENT, PROBE};
    let ex::Inputs::Objects {
        specification_sha256,
        instrument_sha256,
        request_sha256,
        grant_bindings,
        resource_class,
        ..
    } = inputs
    else {
        return Ok(None);
    };
    let role = match request_sha256.as_str() {
        PROBE => Role::Inspector,
        PARENT => Role::Parent,
        _ => return Ok(None),
    };
    let pins: BTreeSet<_> = grant_bindings
        .iter()
        .map(|g| g.artifact_sha256.as_str())
        .collect();
    if *resource_class != ex::ResourceClass::Gpu
        || specification_sha256 != request_sha256
        || sagrada_lab::sha256(raw) != *request_sha256
        || grant_bindings.len() != 6
        || pins
            != BTreeSet::from([
                PLAN,
                WRITER,
                CACHE,
                MANIFEST,
                request_sha256.as_str(),
                instrument_sha256.as_str(),
            ])
    {
        return Err(invalid("Fixed OLMo role requires its six original grants"));
    }
    let original = artifacts.read(instrument_sha256).map_err(storage)?;
    let value = lab_core::decode_record_json(&original)?;
    if lab_core::canonical_record_bytes(&value)? != original {
        return Err(invalid("Noncanonical OLMo deployment"));
    }
    let dep: Deployment = serde_json::from_value(value).map_err(storage)?;
    dep.validate(request_sha256, dep.reservation_nano_usd)?;
    Ok(Some(role))
}

impl Deployment {
    fn validate(&self, request_pin: &str, reservation: u64) -> Result<(), LabError> {
        for (id, prefix) in [
            (&self.workspace_id, "ac-"),
            (&self.app_id, "ap-"),
            (&self.image_id, "im-"),
            (&self.volumes.assets, "vo-"),
            (&self.volumes.scratch, "vo-"),
            (&self.volumes.publication, "vo-"),
        ] {
            let suffix = id
                .strip_prefix(prefix)
                .ok_or_else(|| invalid("OLMo provider object prefix differs"))?;
            validate_id(suffix)?;
        }
        validate_digest(&self.image_manifest_sha256)?;
        validate_digest(&self.worker_release_sha256)?;
        if self.staged_transport_sha256.as_deref().is_some_and(|s| !super::staged_transport::supports(s) || request_pin!=lab_core::olmo::PARENT) {
            return Err(invalid("Wrong staged transport on fixed experiment"));
        }
        if self.schema
            != (if request_pin == lab_core::olmo::PARENT {
                "olmo-gpu-parent-deployment/1"
            } else {
                "olmo-gpu-probe-deployment/1"
            })
            || self.request_sha256 != request_pin
            || reservation == 0
            || self.reservation_nano_usd != reservation
            || !(1..=64000).contains(&self.cpu_milli)
            || !(1..=262144).contains(&self.memory_mib)
            || !(1..=3600).contains(&self.timeout_seconds)
            || !matches!(
                self.gpu.as_str(),
                "L40S" | "A100-40GB" | "A100-80GB" | "H100"
            )
            || BTreeSet::from([
                &self.volumes.assets,
                &self.volumes.scratch,
                &self.volumes.publication,
            ])
            .len()
                != 3
        {
            return Err(invalid(
                "OLMo probe release, mounts, resources or cost differs",
            ));
        }
        Ok(())
    }

    fn guest_prefix() -> [&'static str; 10] {
        [
            "/usr/bin/setpriv",
            "--reuid=10001",
            "--regid=10001",
            "--clear-groups",
            "--no-new-privs",
            "/opt/venv/bin/python",
            "-I",
            "-B",
            "-c",
            include_str!("../../../../src/research_lab/olmo_guest_identity.py"),
        ]
    }

    fn wire(&self, name: &str) -> Vec<u8> {
        let mut args = Self::guest_prefix().to_vec();
        let parent = self.request_sha256 == lab_core::olmo::PARENT;
        if parent {
            args.extend([
                "-c",
                include_str!("../../../../src/research_lab/olmo_parent_anchor.py"),
            ]);
        } else {
            args.extend([
                "/opt/checks/inspect_olmo_worker_v1.py",
                "inspect",
                "--prepared",
                "/inputs/olmo",
                "--asset-root",
                "/assets/olmo",
                "--scratch-root",
                "/scratch/olmo",
                "--publication-root",
                "/published/olmo",
            ]);
        }
        self.render(name, &args, Some(parent), parent, None)
    }

    pub(super) fn render(
        &self,
        name: &str,
        args: &[&str],
        scratch_read_only: Option<bool>,
        publication_read_only: bool,
        publication_cidr: Option<&str>,
    ) -> Vec<u8> {
        fn number(out: &mut Vec<u8>, field: u64, value: u64) {
            varint(out, field << 3);
            varint(out, value);
        }
        let mut sandbox = Vec::new();
        for arg in args {
            proto_bytes(&mut sandbox, 1, arg.as_bytes());
        }
        proto_bytes(&mut sandbox, 3, self.image_id.as_bytes());
        let mut resources = Vec::new();
        number(&mut resources, 2, self.memory_mib);
        number(&mut resources, 3, self.cpu_milli);
        let mut gpu = Vec::new();
        number(&mut gpu, 2, 1);
        proto_bytes(&mut gpu, 4, self.gpu.as_bytes());
        proto_bytes(&mut resources, 4, &gpu);
        number(&mut resources, 5, self.memory_mib);
        number(&mut resources, 7, self.cpu_milli);
        proto_bytes(&mut sandbox, 5, &resources);
        number(&mut sandbox, 7, self.timeout_seconds);
        for (id, path, readonly) in [
            Some((&self.volumes.assets, "/assets/olmo", true)),
            scratch_read_only.map(|ro| (&self.volumes.scratch, "/scratch/olmo", ro)),
            Some((
                &self.volumes.publication,
                "/published/olmo",
                publication_read_only,
            )),
        ].into_iter().flatten() {
            let mut mount = Vec::new();
            proto_bytes(&mut mount, 1, id.as_bytes());
            proto_bytes(&mut mount, 2, path.as_bytes());
            if readonly {
                number(&mut mount, 4, 1);
            }
            proto_bytes(&mut sandbox, 13, &mount);
        }
        if let Some(cidr) = publication_cidr {
            let mut network = vec![8, 3];
            proto_bytes(&mut network, 2, cidr.as_bytes());
            proto_bytes(&mut sandbox, 22, &network);
        } else {
            proto_bytes(&mut sandbox, 22, &[8, 2]);
        } // NetworkAccess.BLOCKED in the pinned SDK.
        proto_bytes(&mut sandbox, 28, b"gvisor");
        proto_bytes(&mut sandbox, 30, name.as_bytes());
        let mut request = Vec::new();
        proto_bytes(&mut request, 1, self.app_id.as_bytes());
        proto_bytes(&mut request, 2, &sandbox);
        request
    }
}

#[derive(Serialize)]
pub struct ProbePreparation {
    schema: &'static str,
    effect: Value,
    read_head: String,
    request_sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    public_inspector_receipt: Option<public_inspector::Contract>,
    #[serde(skip_serializing_if="Option::is_none")]
    staged_worker_selection: Option<Value>,
    #[serde(skip)]
    staged_transport_profile: Option<String>,
    #[serde(skip)]
    sender_release_sha256: Option<String>,
    deployment_sha256: String,
    workspace_id: String,
    reservation_nano_usd: u64,
    sandbox_create_base64: String,
    sandbox_create_sha256: String,
    dispatch_authorized: bool,
}

impl Store {
    /// Read the original granted probe and exact immutable deployment. The caller
    /// supplies the independently selected instrument digest. No start is consumed.
    pub fn prepare_olmo_gpu_probe(
        &self,
        claim: &Envelope,
        deployment_pin: &str,
    ) -> Result<ProbePreparation, LabError> {
        self.prepare_olmo_fixed(claim, deployment_pin, lab_core::olmo::PROBE)
    }
    pub fn prepare_olmo_parent(
        &self,
        claim: &Envelope,
        deployment_pin: &str,
    ) -> Result<ProbePreparation, LabError> {
        self.prepare_olmo_fixed(claim, deployment_pin, lab_core::olmo::PARENT)
    }
    pub(crate) fn prepare_olmo_fixed(
        &self,
        claim: &Envelope,
        deployment_pin: &str,
        pin: &str,
    ) -> Result<ProbePreparation, LabError> {
        lab_core::validate_envelope(claim)?;
        validate_digest(deployment_pin)?;
        let payload = &claim.payload;
        let attempt_id = payload["attempt_id"]
            .as_str()
            .ok_or_else(|| invalid("Probe attempt missing"))?;
        let worker = payload["worker_id"]
            .as_str()
            .ok_or_else(|| invalid("Probe worker missing"))?;
        let reader = SqlReader(&self.connection);
        let info = self.info()?;
        let receipt = self
            .receipt(&claim.command_id)?
            .ok_or_else(|| invalid("Probe claim missing"))?;
        if claim.command_type != "attempt.claim"
            || claim.payload != json!({"attempt_id":attempt_id,"worker_id":worker})
            || lab_core::request_hash(claim)? != receipt.request_hash
            || receipt.sequence > info.sequence
        {
            return Err(invalid("Original probe claim differs"));
        }
        let prepared = selection(
            &reader,
            &self.artifacts,
            &self.private_archives,
            &info.generation,
            &info.head,
            &receipt,
            attempt_id,
            worker,
            deployment_pin,
            ex::AttemptStatus::Dispatching,
        )?;
        if prepared.request_sha256 != pin {
            return Err(invalid("Request does not belong to the selected OLMo role"));
        }
        Ok(prepared)
    }
}

pub(crate) fn consumed_selection(
    reader: &impl StateReader,
    artifacts: &lab_artifacts::ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
    generation: &str,
    claim: &crate::Receipt,
    attempt: &str,
    deployment: &str,
) -> Result<(Value, Vec<u8>), LabError> {
    let worker = claim.outcome["worker_id"]
        .as_str()
        .ok_or_else(|| invalid("OLMo claim worker missing"))?;
    let prep = selection(
        reader,
        artifacts,
        archives,
        generation,
        &claim.head,
        claim,
        attempt,
        worker,
        deployment,
        ex::AttemptStatus::StartConsumed,
    )?;
    let wire = STANDARD
        .decode(&prep.sandbox_create_base64)
        .map_err(storage)?;
    Ok((prep.ticket(), wire))
}

fn selection(
    reader: &impl StateReader,
    artifacts: &lab_artifacts::ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
    generation: &str,
    read_head: &str,
    receipt: &crate::Receipt,
    attempt_id: &str,
    worker: &str,
    deployment_pin: &str,
    status: ex::AttemptStatus,
) -> Result<ProbePreparation, LabError> {
    let (_, attempt) = ex::attempt(reader, attempt_id)?;
    let (_, execution) = ex::execution(reader, &attempt.execution_id)?;
    let owner = execution.scientific_owner()?;
    let inv = reader
        .entity(&format!("investigation:{owner}"))?
        .ok_or_else(|| invalid("Probe investigation missing"))?;
    let capacity = reader
        .entity("resource_capacity:gpu")?
        .ok_or_else(|| invalid("GPU capacity missing"))?;
    let actor = reader
        .entity(&format!("worker:{worker}"))?
        .ok_or_else(|| invalid("Probe worker missing"))?;
    let request_pin = execution.request_sha256.clone();
    let prefix = start_prefix(&request_pin)?;
    let consumed_id = format!("{prefix}{attempt_id}");
    if receipt.outcome
        != json!({"attempt_id":attempt_id,"worker_id":worker,"status":"dispatching",
                                       "dispatch_authorized":false,"external_outcome":"unresolved"})
        || attempt.status != status
        || attempt.worker_id.as_deref() != Some(worker)
        || attempt.consumption_command_id.as_deref()
            != match status {
                ex::AttemptStatus::StartConsumed => Some(consumed_id.as_str()),
                ex::AttemptStatus::Dispatching => None,
                _ => return Err(invalid("Invalid OLMo probe custody stage")),
            }
        || attempt.collection_id.is_some()
        || execution.current_attempt_id != attempt_id
        || execution.hard_conflict
        || execution.resource_class != ex::ResourceClass::Gpu
        || execution.instrument_sha256 != deployment_pin
        || execution.plan_sha256 != PLAN
        || inv.data["accepted_plan_sha256"] != PLAN
        || execution.specification_sha256 != request_pin
        || execution.request_sha256 != request_pin
        || execution.ledger.nominal_reservation() != execution.reservation_nano_usd
        || capacity.data["active_attempt_ids"] != json!([attempt_id])
        || actor.data["active_attempt_id"] != attempt_id
    {
        return Err(invalid(
            "Expected current GPU probe claim, release, reservation and capacity",
        ));
    }
    let expected = BTreeSet::from([
        PLAN,
        WRITER,
        CACHE,
        MANIFEST,
        deployment_pin,
        request_pin.as_str(),
    ]);
    let actual: BTreeSet<&str> = execution
        .grant_bindings
        .iter()
        .map(|g| g.artifact_sha256.as_str())
        .collect();
    if expected.len() != 6 || expected != actual || execution.grant_bindings.len() != 6 {
        return Err(invalid("Exact six OLMo grants required"));
    }
    let mut deployment = None;
    for bound in &execution.grant_bindings {
        let (row, grant) = science::scientific_grant(reader, &bound.grant_id)?;
        if !grant.active
            || grant.investigation_id != owner
            || row.version != bound.version
            || grant.artifact_sha256 != bound.artifact_sha256
            || !(1..=65536).contains(&grant.size_bytes)
        {
            return Err(invalid("OLMo input grant revoked or changed"));
        }
        lab_core::disclosure::require_disclosable(reader, &bound.artifact_sha256)?;
        let bytes = artifacts.read(&grant.artifact_sha256).map_err(storage)?;
        if bytes.len() as u64 != grant.size_bytes
            || sagrada_lab::sha256(&bytes) != grant.artifact_sha256
        {
            return Err(invalid("OLMo original differs"));
        }
        if grant.artifact_sha256 == deployment_pin {
            let doc = lab_core::decode_record_json(&bytes)?;
            if lab_core::canonical_record_bytes(&doc)? != bytes {
                return Err(invalid("Noncanonical OLMo deployment"));
            }
            deployment = Some(serde_json::from_value::<Deployment>(doc).map_err(storage)?);
        }
    }
    let deployment = deployment.ok_or_else(|| invalid("OLMo deployment missing"))?;
    let reservation = u64::try_from(execution.reservation_nano_usd.get())
        .map_err(|_| invalid("Probe reservation must be positive"))?;
    deployment.validate(&request_pin, reservation)?;
    let effect = json!({"authority_generation":generation,"execution_id":execution.execution_id,
            "attempt_id":attempt_id,"worker_id":worker,"claim_command_id":receipt.command_id,"claim_head":receipt.head,
            "consumption_command_id":consumed_id});
    let selected = public_inspector::selected_request(
        reader, archives, &execution, &deployment, generation, &effect,
    )?;
    let mut wire = selected.wire;
    let staged_worker_selection = if deployment.staged_transport_sha256.is_some() {
        let bound = public_inspector::original_admission(reader,&execution)?.ok_or_else(||invalid("No original staged parent admission"))?;
        let activation: lab_core::activation::ActivationData = serde_json::from_value(reader.entity(
            &format!("authority_activation:{}",bound.activation.activation_id))?.ok_or_else(||invalid("Original recovery activation absent"))?.data).map_err(storage)?;
        let [lab_core::activation::Capability::Olmo{campaign,..}] = activation.document.capabilities.as_slice()
            else {return Err(invalid("No enrolled recovery campaign"));};
        let role=lab_core::olmo::Role::Parent;
        let campaign=lab_core::olmo_recovery::selected_campaign(reader,&activation.activation_id,campaign,role,attempt_id)?;
        let resolved=crate::olmo_recovery_selection::staged_selection(reader,artifacts,campaign.as_ref(),role,attempt_id)?;
        let original=artifacts.read(deployment_pin).map_err(storage)?;
        let dep=lab_core::decode_record_json(&original)?;
        wire=super::staged_transport::render(&dep,"parent",&effect,&resolved,None)?;
        Some(resolved)
    } else {None};
    Ok(ProbePreparation {
        staged_transport_profile: deployment.staged_transport_sha256.clone(),
        staged_worker_selection,
        schema: if request_pin == lab_core::olmo::PARENT {
            "olmo-gpu-parent-preparation/1"
        } else {
            "olmo-gpu-probe-preparation/1"
        },
        effect,
        public_inspector_receipt: selected.contract,
        sender_release_sha256: selected.sender_sha256,
        read_head: read_head.into(),
        request_sha256: request_pin,
        deployment_sha256: deployment_pin.into(),
        workspace_id: deployment.workspace_id,
        reservation_nano_usd: reservation,
        sandbox_create_base64: STANDARD.encode(&wire),
        sandbox_create_sha256: sagrada_lab::sha256(&wire),
        dispatch_authorized: false,
    })
}

/// The receiver gets a request only by taking the original Rust start permit.
/// The qualified sender must also match the deployment and exact SDK request.
impl ProbePreparation {
    fn ticket(&self) -> Value {
        let mut ticket = self.effect.clone();
        ticket["deployment_sha256"] = json!(self.deployment_sha256);
        ticket["request_sha256"] = json!(self.request_sha256);
        ticket["workspace_id"] = json!(self.workspace_id);
        ticket["reservation_nano_usd"] = json!(self.reservation_nano_usd);
        if let Some(selection)=&self.staged_worker_selection {
            ticket["staged_transport_sha256"]=json!(&self.staged_transport_profile);
            ticket["staged_worker_selection"]=selection.clone();
        }
        if let Some(contract) = &self.public_inspector_receipt {
            ticket["public_inspector_receipt"] = json!(contract);
        }
        ticket
    }

    pub(crate) fn matches_start(
        &self,
        command: &Envelope,
        generation: &str,
        sender: &ProbeSelection,
    ) -> bool {
        sender
            .generation
            .as_deref()
            .is_none_or(|selected| selected == generation)
            && self.effect["authority_generation"] == generation
            && self.sender_release_sha256 == sender.config_sha256
            && self.deployment_sha256 == sender.deployment_sha256
            && sender
                .wire_sha256
                .as_deref()
                .is_none_or(|pin| pin == self.sandbox_create_sha256)
            && self.effect["consumption_command_id"] == command.command_id
            && command.command_type == "attempt.consume_start"
            && command.payload
                == json!({"attempt_id":self.effect["attempt_id"],"worker_id":self.effect["worker_id"]})
    }
}

/// Immutable selection held by the supervising process. This type cannot authorize an RPC.
pub struct ProbeSelection {
    deployment_sha256: String,
    wire_sha256: Option<String>,
    pub(crate) config_sha256: Option<String>,
    generation: Option<String>,
    pub(crate) request_sha256: String,
}

impl ProbeSelection {
    #[cfg(feature = "olmo-probe-rehearsal")]
    pub fn fixture(deployment_sha256: &str, wire_sha256: &str) -> Result<Self, LabError> {
        validate_digest(deployment_sha256)?;
        validate_digest(wire_sha256)?;
        Ok(Self {
            deployment_sha256: deployment_sha256.into(),
            wire_sha256: Some(wire_sha256.into()),
            config_sha256: None,
            generation: None,
            request_sha256: REQUEST_SHA256.into(),
        })
    }
    #[cfg(target_os = "linux")]
    pub fn installed(receiver: &super::native_socket::OlmoProbeSocket) -> Result<Self, LabError> {
        receiver.check_current()?;
        Ok(Self {
            deployment_sha256: receiver.deployment_sha256().into(),
            wire_sha256: None,
            config_sha256: Some(receiver.config_sha256().into()),
            generation: Some(receiver.generation().into()),
            request_sha256: receiver.request_sha256().into(),
        })
    }
    pub(crate) fn deployment_sha256(&self) -> &str {
        &self.deployment_sha256
    }
}

/// A process-local, move-only capability. There is no recovery constructor.
pub struct ProbePermit {
    start: crate::execution::StartPermit,
    preparation: ProbePreparation,
    command: Envelope,
    receipt: crate::Receipt,
}

pub enum ProbeStart {
    Retained(crate::Receipt),
    Fresh {
        receipt: crate::Receipt,
        permit: ProbePermit,
    },
}

impl ProbePermit {
    pub(crate) fn from_start(
        start: crate::execution::StartPermit,
        preparation: ProbePreparation,
        command: Envelope,
        receipt: crate::Receipt,
    ) -> Self {
        Self {
            start,
            preparation,
            command,
            receipt,
        }
    }

    #[cfg(feature = "olmo-probe-rehearsal")]
    pub fn capture_fixture(
        self,
        store: &mut Store,
    ) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let attempt = &self.start.ticket().attempt_id;
        let claim = self.preparation.effect["claim_command_id"]
            .as_str()
            .ok_or_else(|| invalid("Probe claim missing"))?;
        if self.start.ticket().authority_generation != "local-olmo"
            || self.start.ticket().worker_id != "probe-fixture"
        {
            return Err(invalid("Fixture capture requires the disposable authority"));
        }
        let (ticket, wire, consumption) = store.native_checkpoint_create_source(claim, attempt)?;
        if self.command.command_id != ticket["consumption_command_id"]
            || self.receipt.sequence != consumption["receipt"]["sequence"]
        {
            return Err(invalid(
                "Rehearsal accounting differs from its original start",
            ));
        }
        let (frame, _) = super::native_create::create_frame_for(
            "olmo-gpu-probe-sidecar-request/1",
            &ticket,
            &wire,
            &consumption,
            self.start.olmo_deadline(),
        )?;
        store.retain_native_create_custody(claim, attempt, &frame)?;
        self.retain_original()
    }

    /// Retain the exact request bytes under the original permit. The returned
    /// artifact reference carries no start or network authority.
    pub fn retain_original(self) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let prep = self.preparation;
        let raw = STANDARD
            .decode(&prep.sandbox_create_base64)
            .map_err(storage)?;
        if sagrada_lab::sha256(&raw) != prep.sandbox_create_sha256
            || self.receipt.request_hash != lab_core::request_hash(&self.command)?
            || self.receipt.sequence != self.start.ticket().consumption_sequence
        {
            return Err(invalid("OLMo prepared original differs"));
        }
        self.start.retain_olmo_original(
            prep.effect,
            &prep.deployment_sha256,
            &prep.request_sha256,
            &raw,
        )
    }

    /// Transport is available only to the original process-local permit and a
    /// live, pinned Linux manager peer. The owning admission must first supply
    /// current operating authority for that same sender configuration.
    #[cfg(target_os = "linux")]
    pub fn send(
        self,
        store: &mut Store,
        receiver: &super::native_socket::OlmoProbeSocket,
    ) -> Result<lab_artifacts::ArtifactRef, LabError> {
        let prep = self.preparation;
        let wire = STANDARD
            .decode(&prep.sandbox_create_base64)
            .map_err(storage)?;
        if receiver.deployment_sha256() != prep.deployment_sha256
            || prep.sender_release_sha256.as_deref() != Some(receiver.config_sha256())
            || prep.effect["authority_generation"] != receiver.generation()
            || sagrada_lab::sha256(&wire) != prep.sandbox_create_sha256
        {
            return Err(invalid("Installed OLMo sender or invocation differs"));
        }
        let ticket = prep.ticket();
        self.start
            .send_olmo_original(store, receiver, &ticket, &wire, self.command, self.receipt)
    }
}
