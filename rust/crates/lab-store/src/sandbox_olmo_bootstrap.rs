//! Issue one Rust-owned stdin write for the already created numerical job.
//! All input bytes come from the publisher's authenticated scope index.
use super::{invalid, native_create_observation as create};
use crate::{storage, Receipt, SqlReader, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    activation, execution as ex, olmo, remote::ObjectRef, sandbox as core, Envelope, LabError,
    StateReader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, value::RawValue, Value};
use std::collections::BTreeMap;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Packet<'a> {
    schema: String,
    #[serde(borrow)]
    input: &'a RawValue,
    #[serde(borrow)]
    publication: &'a RawValue,
    input_sha256: String,
    scope_sha256: String,
}
fn part<'a>(raw: &'a RawValue, k: &str) -> Result<&'a RawValue, LabError> {
    let map: BTreeMap<&str, &RawValue> = serde_json::from_str(raw.get()).map_err(storage)?;
    map.get(k)
        .copied()
        .ok_or_else(|| invalid("OLMo bootstrap original member missing"))
}
fn hash_member(raw: &RawValue, k: &str) -> Result<String, LabError> {
    Ok(sagrada_lab::sha256(part(raw, k)?.get().as_bytes()))
}
fn node(raw: &RawValue) -> Result<Value, LabError> {
    serde_json::from_str(raw.get()).map_err(storage)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str()
        .ok_or_else(|| invalid("OLMo bootstrap identity missing"))
}

struct Owned {
    task: olmo::NativeTask,
    sender_sha: String,
    deployment_sha: String,
    generation: String,
    packet: Vec<u8>,
    wire: Vec<u8>,
}
fn original<T: serde::de::DeserializeOwned>(
    r: &impl StateReader,
    key: &str,
) -> Result<T, LabError> {
    serde_json::from_value(
        r.entity(key)?
            .ok_or_else(|| invalid("OLMo numerical authority missing"))?
            .data,
    )
    .map_err(storage)
}
fn wire(sandbox: &str, raw: &[u8]) -> Result<Vec<u8>, LabError> {
    if raw.is_empty() || raw.len() > 768 * 1024 {
        return Err(invalid("OLMo numerical stdin exceeds bound"));
    }
    let mut bytes = (raw.len() as u32).to_be_bytes().to_vec();
    bytes.extend_from_slice(raw);
    let mut out = Vec::new();
    super::proto_bytes(&mut out, 1, sandbox.as_bytes());
    super::proto_bytes(&mut out, 2, &bytes);
    out.extend_from_slice(&[0x18, 1, 0x20, 1]);
    Ok(out)
}
fn source(
    r: &impl StateReader,
    private: &ArtifactStore,
    archives: &ArchiveStore,
    attempt: &str,
) -> Result<Owned, LabError> {
    let task: olmo::NativeTask = original(r, &format!("olmo_native_task:{attempt}"))?;
    let grant: olmo::PublicationGrant = original(r, &format!("olmo_publication_grant:{attempt}"))?;
    if task.stage.attempt_id != attempt
        || grant.schema != "olmo-rust-publication-grant/1"
        || grant.task != task
    {
        return Err(invalid(
            "Original OLMo authenticated publication grant missing",
        ));
    }
    let (_, e) = ex::execution(r, &task.stage.execution_id)?;
    let scope: activation::ActivationData = original(
        r,
        &format!("authority_activation:{}", task.stage.activation_id),
    )?;
    let [activation::Capability::Olmo { campaign, .. }] = scope.document.capabilities.as_slice()
    else {
        return Err(invalid("OLMo bootstrap activation missing"));
    };
    let resolved_campaign=lab_core::olmo_recovery::selected_campaign(r,&scope.activation_id,campaign,task.stage.role,attempt)?;
    let campaign=resolved_campaign.as_ref();
    let stage = &campaign.stages[&task.stage.role];
    let sender: Value = serde_json::from_slice(
        &archives
            .read(&stage.sender_release_sha256)
            .map_err(storage)?,
    )
    .map_err(storage)?;
    let custody: core::NativeCreateCustody =
        original(r, &format!("native_checkpoint_create_custody:{attempt}"))?;
    let origin: Value = serde_json::from_slice(&create::original(
        private,
        &custody.request,
        super::MAX_OLMO_CREATE_CUSTODY,
    )?)
    .map_err(storage)?;
    let ticket = &origin["ticket"];
    let packet = create::original(private, &grant.packet, 768 * 1024)?;
    let p: Packet = serde_json::from_slice(&packet).map_err(storage)?;
    let grant_raw = part(p.input, "grant")?;
    let delivery = part(grant_raw, "delivery")?;
    let resolved = part(delivery, "resolved")?;
    let g = node(grant_raw)?;
    let input = node(p.input)?;
    let pub_config = node(p.publication)?;
    let pub_scope = &pub_config["scope"];
    let req = &g["delivery"]["request"];
    let binding = &req["binding"];
    let pins = &input["pins"];
    let role = task.stage.role;
    let scientific = match role {
        olmo::Role::Writer => hash_member(resolved, "command")?,
        olmo::Role::ReadUpdate2 | olmo::Role::ReadUpdate3 => {
            hash_member(resolved, "reader_request")?
        }
        _ => return Err(invalid("Bootstrap requires a numerical stage")),
    };
    let ca = text(&pub_config, "ca_pem")?;
    let credential = text(&pub_config, "token")?;
    lab_core::validate_digest(credential)?;
    let ep = &sender["deployment"]["publication_endpoint"];
    if credential.len() != 64
        || ca.len() > 256 * 1024
        || sagrada_lab::sha256(ca.as_bytes()) != text(ep, "ca_sha256")?
        || p.schema != "olmo-numerical-bootstrap/1"
        || p.input_sha256 != sagrada_lab::sha256(p.input.get().as_bytes())
        || p.scope_sha256 != hash_member(p.publication, "scope")?
        || hash_member(p.input, "source_release")? != olmo::WORKER
        || pub_scope["publication_release_sha256"] != olmo::WORKER
        || pub_scope["publication_release"] != input["source_release"]
        || pub_scope["endpoint"] != *ep
        || pub_scope["schema"] != "language-publication-scope/1"
        || g["remote_job_id"] != task.sandbox_id
        || g["remote_invocation_id"] != task.task_id
        || g["remote_job_id"] != pub_scope["remote_job_id"]
        || g["remote_invocation_id"] != pub_scope["remote_invocation_id"]
        || g["binding_id"] != pub_scope["binding_id"]
        || g["request_sha256"] != pub_scope["request_sha256"]
        || pins["expected_binding_id"] != g["binding_id"]
        || pins["expected_request_sha256"] != g["request_sha256"]
        || g["delivery_sha256"] != hash_member(grant_raw, "delivery")?
        || pins["expected_delivery_sha256"] != g["delivery_sha256"]
        || g["start_authorized"] != true
        || [
            "retry_authorized",
            "provider_attested",
            "accepted",
            "reservation_released",
        ]
        .iter()
        .any(|k| g[k] != false)
        || req["route"] != "pinned_pretrained"
        || req["runtime_sha256"] != ticket["runtime_sha256"]
        || binding["execution_id"] != task.stage.execution_id
        || binding["attempt_id"] != attempt
        || binding["claim_id"] != custody.claim_command_id
        || binding["claim_head"] != ticket["claim_head"]
        || binding["spec_id"] != format!("spec_{}", e.specification_sha256)
        || ticket["instrument_sha256"] != e.instrument_sha256
        || ticket["request_sha256"] != scientific
        || scientific != e.request_sha256
        || scientific != task.stage.request_sha256
        || ticket["role"] != json!(role)
        || ticket["deployment_sha256"] != stage.deployment_sha256
        || ticket["parent_tensor_sha256"].as_str().is_none()
        || task.consumption_sequence != custody.consumption_sequence
    {
        return Err(invalid("OLMo private bootstrap differs from the original claim, report receiver, task or released worker"));
    }
    let wire = wire(&task.sandbox_id, &packet)?;
    Ok(Owned {
        task,
        generation: scope.document.target_generation,
        deployment_sha: stage.deployment_sha256.clone(),
        sender_sha: stage.sender_release_sha256.clone(),
        packet,
        wire,
    })
}
fn pin(raw: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
fn evidence(c: &Envelope, owned: &Owned) -> ex::Evidence {
    bootstrap_evidence(c, owned, None)
}
fn bootstrap_evidence(
    c: &Envelope,
    owned: &Owned,
    source: Option<olmo::RoleSourceUse>,
) -> ex::Evidence {
    let intent = core::PhaseIntent {
        attempt_id: owned.task.stage.attempt_id.clone(),
        phase: "bootstrap".into(),
        prepared: pin(&owned.wire),
        payload: pin(&owned.packet),
        consumption_command_id: c.command_id.clone(),
    };
    ex::Evidence::Sandbox {
        evidence: match source {
            Some(source) => core::Evidence::OlmoReplacementBootstrap { intent, source },
            None => core::Evidence::OlmoBootstrap { intent },
        },
    }
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    private: &ArtifactStore,
    archives: &ArchiveStore,
    writes: &[lab_core::Entity],
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let o = source(r, private, archives, text(&c.payload, "attempt_id")?)?;
    if create::original(private, &pin(&o.wire), 768 * 1024 + 256)? != o.wire {
        return Err(invalid("OLMo original stdin wire missing"));
    }
    let marker = writes
        .iter()
        .find(|e| e.key == format!("olmo_stdin_source:{}", c.command_id));
    let start_key = format!("olmo_role_source:{}", o.task.stage.consumption_command_id);
    let evidence = if r.entity(&start_key)?.is_some() {
        let (task, bound, active, start) =
            crate::olmo_role_source::bootstrap_context(r, &o.task.stage.attempt_id)?;
        let start = start.ok_or_else(|| invalid("original replacement role proof missing"))?;
        let row = marker.ok_or_else(|| invalid("replacement stdin source missing"))?;
        let data: olmo::RoleSourceUse =
            serde_json::from_value(row.data.clone()).map_err(storage)?;
        let prior = crate::activation::prior_role_source_window(private, archives, &active)?
            .ok_or_else(|| invalid("replacement activation source missing"))?;
        let campaign=crate::olmo_role_source::campaign_for_command(r,c,&active,task.stage.role)?;
        crate::olmo_role_source::verify_bootstrap_selected(
            c,
            archives,
            &start,
            &data,
            &prior,
            &active,
            &bound,
            task.stage.role,Some(campaign.as_ref()),
        )?;
        bootstrap_evidence(c, &o, Some(data))
    } else {
        if marker.is_some() {
            return Err(invalid("unexpected replacement stdin source"));
        }
        evidence(c, &o)
    };
    ex::decide(c, r, &evidence)
}
#[cfg(target_os = "linux")]
impl Store {
    fn prepare_olmo_stdin(
        &self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
        replacement: bool,
    ) -> Result<
        (
            Owned,
            Envelope,
            activation::AdmittedEffect,
            activation::ActivationData,
        ),
        LabError,
    > {
        let command_id = format!("olmo-stdin-{attempt}");
        let r = SqlReader(&self.connection);
        let owned = source(&r, &self.private_artifacts, &self.private_archives, attempt)?;
        let sender: Value = serde_json::from_slice(
            &self
                .private_archives
                .read(&owned.sender_sha)
                .map_err(storage)?,
        )
        .map_err(storage)?;
        let (endpoint, _) = super::olmo_numerical::endpoint(&sender["deployment"])?;
        let listener = self
            .olmo_listener
            .as_ref()
            .ok_or_else(|| invalid("OLMo TLS receiver inactive before stdin"))?;
        listener.current(
            &owned.task.stage.activation_id,
            &owned.generation,
            &endpoint,
        )?;
        let stage = &owned.task.stage;
        if socket.role() != stage.role
            || socket.config_sha256() != owned.sender_sha
            || socket.deployment_sha256() != owned.deployment_sha
            || socket.generation() != owned.generation
        {
            return Err(invalid("Current installed OLMo sender differs"));
        }
        let (a, _) = ex::attempt(&r, attempt)?;
        let (_, e) = ex::execution(&r, &stage.execution_id)?;
        let (pointer, active) = activation::require_active(&r)?
            .ok_or_else(|| invalid("OLMo bootstrap activation inactive"))?;
        let bound = activation::execution_binding(&r, &e)?
            .ok_or_else(|| invalid("OLMo bootstrap role missing"))?;
        let c = Envelope {
            schema_version: 2,
            command_type: "remote_sandbox.bootstrap_consume".into(),
            command_id,
            expected_head: if replacement {
                Some(self.info()?.head)
            } else {
                None
            },
            preconditions: BTreeMap::from([
                (a.key, a.version),
                (pointer.key, pointer.version),
                (format!("olmo_native_task:{attempt}"), 1),
                (format!("olmo_publication_grant:{attempt}"), 1),
                (format!("sandbox_bootstrap_intent:{attempt}"), 0),
            ]),
            payload: json!({"attempt_id":attempt,"payload_sha256":sagrada_lab::sha256(&owned.packet),"prepared_sha256":sagrada_lab::sha256(&owned.wire)}),
        };
        ex::decide(&c, &r, &evidence(&c, &owned))?;
        Ok((owned, c, bound, active))
    }

    fn replacement_stdin_receipt(
        &self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
    ) -> Result<Option<Receipt>, LabError> {
        lab_core::validate_id(attempt)?;
        if self.gpu_campaign_gate.is_none() || !socket.role().numerical() {
            return Err(invalid("replacement numerical campaign required"));
        }
        let task: olmo::NativeTask = original(
            &SqlReader(&self.connection),
            &format!("olmo_native_task:{attempt}"),
        )?;
        if task.stage.role != socket.role() || task.stage.attempt_id != attempt {
            return Err(invalid("incorrect original numerical task"));
        }
        self.receipt(&format!("olmo-stdin-{attempt}"))
    }

    pub fn prepare_replacement_olmo_stdin_challenge(
        &self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
        broker: &crate::replacement_storage::cloud_fence::RoleFenceBroker,
    ) -> Result<Value, LabError> {
        if let Some(receipt) = self.replacement_stdin_receipt(attempt, socket)? {
            return serde_json::to_value(receipt).map_err(storage);
        }
        let (_, command, _, _) = self.prepare_olmo_stdin(attempt, socket, true)?;
        let challenge = broker.request_stdin(self, &command, socket)?;
        Ok(json!({"command":command,"challenge":challenge}))
    }

    pub fn deliver_olmo_numerical_stdin(
        &mut self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
        verifier: &crate::activation::FixedOperationalVerifier,
    ) -> Result<(Receipt, Option<lab_artifacts::ArtifactRef>), LabError> {
        self.deliver_olmo_stdin_with_source(attempt, socket, verifier, None)
    }

    pub fn deliver_replacement_olmo_stdin(
        &mut self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
        verifier: &crate::activation::FixedOperationalVerifier,
        broker: &crate::replacement_storage::cloud_fence::RoleFenceBroker,
    ) -> Result<(Receipt, Option<lab_artifacts::ArtifactRef>), LabError> {
        self.deliver_olmo_stdin_with_source(attempt, socket, verifier, Some(broker))
    }

    fn deliver_olmo_stdin_with_source(
        &mut self,
        attempt: &str,
        socket: &super::native_socket::OlmoProbeSocket,
        verifier: &crate::activation::FixedOperationalVerifier,
        broker: Option<&crate::replacement_storage::cloud_fence::RoleFenceBroker>,
    ) -> Result<(Receipt, Option<lab_artifacts::ArtifactRef>), LabError> {
        lab_core::validate_id(attempt)?;
        if self.gpu_campaign_gate.is_some() != broker.is_some() {
            return Err(invalid(
                "bootstrap verifier differs from the active Store profile",
            ));
        }
        let old = if broker.is_some() {
            self.replacement_stdin_receipt(attempt, socket)?
        } else {
            self.receipt(&format!("olmo-stdin-{attempt}"))?
        };
        if let Some(old) = old {
            return Ok((old, None));
        }
        let (owned, c, bound, active) =
            self.prepare_olmo_stdin(attempt, socket, broker.is_some())?;
        let stage = &owned.task.stage;
        let (proof, source) = if let Some(broker) = broker {
            let witness = broker.take_stdin(self, &c, socket)?;
            let (proof, data) =
                verifier.role_bootstrap_proof(&c, &owned.generation, &bound, &active, witness)?;
            (proof, Some(data))
        } else {
            (
                verifier.start_proof(&c, &owned.generation, &bound, &active, &owned.sender_sha)?,
                None,
            )
        };
        let fresh = || -> Result<(), LabError> {
            socket.check_current()?;
            match (&proof.current_access, &proof.role_access) {
                (Some(access), None) if broker.is_none() && access.is_fresh() => (),
                (None, Some(access)) if broker.is_some() => access.check(&c)?,
                _ => return Err(invalid("Current OLMo bootstrap access expired")),
            }
            if std::time::Instant::now() >= proof.expires {
                return Err(invalid("Current OLMo bootstrap access expired"));
            }
            Ok(())
        };
        fresh()?;
        let ev = bootstrap_evidence(&c, &owned, source);
        ex::decide(&c, &SqlReader(&self.connection), &ev)?;
        self.private_artifacts.put(&owned.wire).map_err(storage)?;
        let (receipt, newly_committed) = if broker.is_some() {
            self.commit_start_with_serial_account(
                &c,
                &ev,
                proof.expires,
                None,
                None,
                None,
                proof.role_access.as_ref(),
            )?
        } else {
            (self.execute_bound(&c, None, None, Some(&ev))?, true)
        };
        if !newly_committed {
            return Ok((receipt, None));
        }
        fresh()?;
        let deadline = super::monotonic_ns()?.saturating_add(
            u64::try_from(
                proof
                    .expires
                    .saturating_duration_since(std::time::Instant::now())
                    .as_nanos()
                    .min(20_000_000_000),
            )
            .map_err(storage)?,
        );
        let mut nonce = [0u8; 32];
        use std::io::Read;
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut nonce))
            .map_err(storage)?;
        let inner = lab_core::canonical_artifact_record_bytes_v1(
            &json!({"schema_version":1,"profile":"rust_modal_sandbox_ipc_v1","phase":"bootstrap",
            "exchange_nonce":nonce.iter().map(|v|format!("{v:02x}")).collect::<String>(),"authority_generation":owned.generation,"attempt_id":attempt,"worker_id":stage.worker_id,
            "consumption_command_id":c.command_id,"consumption_sequence":receipt.sequence,"deadline_monotonic_ns":deadline,"prepared_proto_base64":STANDARD.encode(&owned.wire),
            "prepared_proto_sha256":pin(&owned.wire).sha256}),
        )?;
        let ticket = json!({"authority_generation":owned.generation,"deployment_sha256":owned.deployment_sha,"execution_id":stage.execution_id,
            "attempt_id":attempt,"worker_id":stage.worker_id,"consumption_command_id":stage.consumption_command_id,"consumption_sequence":owned.task.consumption_sequence});
        let frame = lab_core::canonical_artifact_record_bytes_v1(
            &json!({"schema":"olmo-numerical-bootstrap-exchange/1","frame_base64":STANDARD.encode(inner),
            "ticket":ticket,"consumption":{"command":c,"receipt":receipt},"packet_base64":STANDARD.encode(&owned.packet),"packet_sha256":pin(&owned.packet).sha256,
            "sandbox_id":owned.task.sandbox_id,"task_id":owned.task.task_id,"create_reply_sha256":owned.task.create_reply_sha256,"task_response_sha256":owned.task.task_reply_sha256}),
        )?;
        // This freshly committed unique intent is the only caller of the mutable
        // stdin exchange. A duplicate request returns the original receipt above.
        fresh()?;
        let artifact = socket.send_bootstrap(
            &self.private_artifacts,
            &frame,
            attempt,
            receipt.sequence,
            deadline,
        )?;
        let observed = exchange_evidence(
            &owned,
            &receipt,
            &self.private_artifacts,
            &self.private_archives,
            &artifact.sha256,
        )?;
        let c = Envelope {
            schema_version: 2,
            command_type: core::OLMO_STDIN_OBSERVE.into(),
            command_id: format!(
                "olmo-stdin-observe-{}",
                sagrada_lab::sha256(attempt.as_bytes())
            ),
            expected_head: None,
            preconditions: BTreeMap::from([
                (format!("sandbox_bootstrap_intent:{attempt}"), 1),
                (format!("olmo_stdin_observation:{attempt}"), 0),
            ]),
            payload: json!({"attempt_id":attempt,"journal_sha256":artifact.sha256}),
        };
        self.execute_bound(&c, None, None, Some(&observed))?;
        Ok((receipt, Some(artifact)))
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StdinReply {
    schema: String,
    frame_sha256: String,
    acknowledged: bool,
    account: super::Operation,
    task: super::Operation,
    operation: super::Operation,
}
fn response_bound(
    owned: &Owned,
    outer: &Value,
    frame: &[u8],
    observed: u64,
    sender: &Value,
) -> Result<(), LabError> {
    let (header, body) = frame
        .split_at_checked(4)
        .ok_or_else(|| invalid("OLMo stdin reply truncated"))?;
    if u32::from_be_bytes(header.try_into().unwrap()) as usize != body.len()
        || body.is_empty()
        || body.len() > super::MAX_FRAME
    {
        return Err(invalid("OLMo stdin reply frame differs"));
    }
    let reply: StdinReply = serde_json::from_slice(body).map_err(storage)?;
    let inner = STANDARD
        .decode(text(outer, "frame_base64")?)
        .map_err(storage)?;
    let msg = lab_core::decode_artifact_record_json_v1(&inner)?;
    if !reply.acknowledged
        || reply.schema != "olmo-numerical-bootstrap-original/1"
        || reply.frame_sha256 != sagrada_lab::sha256(&inner)
        || observed == 0
        || observed >= msg["deadline_monotonic_ns"].as_u64().unwrap_or_default()
    {
        return Err(invalid("OLMo stdin acknowledgement late or unavailable"));
    }
    let account = create::rpc_response(&reply.account, "TokenInfoGet", b"", 256 * 1024)?;
    let (token, workspace, name) = super::stdout::token_identity(&account)?;
    let selected = lab_core::canonical_record_bytes(
        &json!({"schema_version":1,"profile":"rust_modal_selected_client_v1","endpoint":"https://api.modal.com",
        "client_type":"CLIENT_TYPE_CLIENT","token_id":token}),
    )?;
    if sender["expected_workspace_id"] != workspace
        || sender["expected_workspace_name"] != name
        || sender["expected_client_reference_sha256"] != sagrada_lab::sha256(&selected)
    {
        return Err(invalid("OLMo stdin account differs"));
    }
    let task = create::rpc_response(
        &reply.task,
        "SandboxGetTaskId",
        &super::prepare_read("task", &owned.task.sandbox_id)?,
        8192,
    )?;
    let mut sandbox = Vec::new();
    super::proto_bytes(&mut sandbox, 1, owned.task.sandbox_id.as_bytes());
    super::stdout::verify_bootstrap_target(
        &lab_core::worker_gate::SandboxIdentityV1 {
            sandbox_id: owned.task.sandbox_id.clone(),
            task_id: owned.task.task_id.clone(),
        },
        &sandbox,
        &task,
    )?;
    let op = reply.operation;
    if !op.rpc_entered
        || op.method != "SandboxStdinWrite"
        || op.request.bytes(owned.wire.len())? != owned.wire
        || op.response_size != Some(0)
        || !op
            .response
            .ok_or_else(|| invalid("Missing OLMo stdin original"))?
            .bytes(0)?
            .is_empty()
    {
        return Err(invalid("OLMo one-use stdin original differs"));
    }
    Ok(())
}
fn exchange_evidence(
    owned: &Owned,
    receipt: &Receipt,
    private: &ArtifactStore,
    archives: &ArchiveStore,
    sha: &str,
) -> Result<ex::Evidence, LabError> {
    use crate::modal_sidecar::IoOutcome;
    let raw = private.read(sha).map_err(storage)?;
    if raw.is_empty() || raw.len() > 16384 {
        return Err(invalid("OLMo stdin journal size"));
    }
    let j: create::Journal = serde_json::from_slice(&raw).map_err(storage)?;
    let obj = |r: &lab_artifacts::ArtifactRef| ObjectRef {
        sha256: r.sha256.clone(),
        size_bytes: r.bytes,
    };
    let request = obj(&j.request);
    let outer_raw = create::original(private, &request, super::MAX_FRAME)?;
    let outer = lab_core::decode_artifact_record_json_v1(&outer_raw)?;
    let t = &owned.task;
    let st = &t.stage;
    let inner = STANDARD
        .decode(text(&outer, "frame_base64")?)
        .map_err(storage)?;
    let msg = lab_core::decode_artifact_record_json_v1(&inner)?;
    let cmd: Envelope =
        serde_json::from_value(outer["consumption"]["command"].clone()).map_err(storage)?;
    if j.schema != "olmo-numerical-stdin-exchange/1"
        || j.attempt_id != st.attempt_id
        || j.consumption_sequence != receipt.sequence
        || outer["schema"] != "olmo-numerical-bootstrap-exchange/1"
        || outer["sandbox_id"] != t.sandbox_id
        || outer["task_id"] != t.task_id
        || outer["create_reply_sha256"] != t.create_reply_sha256
        || outer["task_response_sha256"] != t.task_reply_sha256
        || outer["packet_sha256"] != sagrada_lab::sha256(&owned.packet)
        || STANDARD
            .decode(text(&outer, "packet_base64")?)
            .map_err(storage)?
            != owned.packet
        || msg["phase"] != "bootstrap"
        || msg["authority_generation"] != owned.generation
        || msg["attempt_id"] != st.attempt_id
        || msg["worker_id"] != st.worker_id
        || msg["consumption_command_id"] != receipt.command_id
        || msg["consumption_sequence"] != receipt.sequence
        || msg["prepared_proto_sha256"] != sagrada_lab::sha256(&owned.wire)
        || STANDARD
            .decode(text(&msg, "prepared_proto_base64")?)
            .map_err(storage)?
            != owned.wire
        || outer["consumption"]["receipt"] != serde_json::to_value(receipt).map_err(storage)?
        || lab_core::request_hash(&cmd)? != receipt.request_hash
        || outer["ticket"]
            != json!({"authority_generation":owned.generation,"deployment_sha256":owned.deployment_sha,"execution_id":st.execution_id,
            "attempt_id":st.attempt_id,"worker_id":st.worker_id,"consumption_command_id":st.consumption_command_id,"consumption_sequence":t.consumption_sequence})
    {
        return Err(invalid(
            "OLMo stdin exchange differs from the committed intent",
        ));
    }
    let response = j.response_frame.as_ref().map(obj);
    let bytes = response
        .as_ref()
        .map(|r| create::original(private, r, super::MAX_FRAME + 4))
        .transpose()?;
    let total = outer_raw.len() + 4;
    if match j.io_outcome {
        IoOutcome::ConnectFailed | IoOutcome::PeerRefused => j.sent_bytes != 0 || bytes.is_some(),
        IoOutcome::WriteIncomplete => j.sent_bytes >= total || bytes.is_some(),
        _ => j.sent_bytes != total,
    } {
        return Err(invalid("OLMo stdin journal byte counts differ"));
    }
    let sender: Value = serde_json::from_slice(&archives.read(&owned.sender_sha).map_err(storage)?)
        .map_err(storage)?;
    let acknowledged = j.io_outcome == IoOutcome::ResponseComplete
        && bytes.as_ref().is_some_and(|b| {
            response_bound(
                owned,
                &outer,
                b,
                j.observed_monotonic_ns.unwrap_or_default(),
                &sender,
            )
            .is_ok()
        });
    Ok(ex::Evidence::Sandbox {
        evidence: core::Evidence::OlmoStdin {
            observation: core::NativeCreateObservation {
                attempt_id: st.attempt_id.clone(),
                consumption_sequence: receipt.sequence,
                request,
                journal: pin(&raw),
                response_frame: response,
                response_bound: acknowledged,
            },
        },
    })
}
pub(crate) fn replay_observation(
    c: &Envelope,
    r: &impl StateReader,
    db: &rusqlite::Connection,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let attempt = text(&c.payload, "attempt_id")?;
    let owned = source(r, private, archives, attempt)?;
    let receipt = crate::read_receipt(db, &format!("olmo-stdin-{attempt}"))?
        .ok_or_else(|| invalid("OLMo stdin receipt missing"))?;
    ex::decide(
        c,
        r,
        &exchange_evidence(
            &owned,
            &receipt,
            private,
            archives,
            text(&c.payload, "journal_sha256")?,
        )?,
    )
}
