//! Derive one task-scoped package from original local scientific grants,
//! original native provider task, and the physically qualified TLS receiver.
use super::{invalid, native_create_observation as create};
use crate::{
    olmo_scope_packet::{self, ScopeInputs, WriterOrigin},
    storage, Receipt, SqlReader, Store,
};
use lab_artifacts::{ArchiveStore, ArtifactStore};
use lab_core::{
    activation, execution as ex, olmo, remote::ObjectRef, sandbox as core, science, Envelope,
    LabError, StateReader,
};
use serde_json::{json, Value};
use std::collections::BTreeMap;

fn row<T: serde::de::DeserializeOwned>(r: &impl StateReader, k: &str) -> Result<T, LabError> {
    serde_json::from_value(
        r.entity(k)?
            .ok_or_else(|| invalid("OLMo scope original missing"))?
            .data,
    )
    .map_err(storage)
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str()
        .ok_or_else(|| invalid("OLMo scope identity missing"))
}
fn pin(raw: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
fn public(a: &ArtifactStore, id: &str) -> Result<Vec<u8>, LabError> {
    let bytes = a.read(id).map_err(storage)?;
    if bytes.is_empty() || bytes.len() > 1024 * 1024 || sagrada_lab::sha256(&bytes) != id {
        return Err(invalid(
            "OLMo scientific original changed or exceeded scope size",
        ));
    }
    Ok(bytes)
}
struct Writer {
    task: olmo::NativeTask,
    report: Vec<u8>,
    result: Vec<u8>,
    command: Vec<u8>,
    readback: olmo::Readback,
}
struct Prepared {
    grant: olmo::PublicationGrant,
    binding: String,
    packet: Vec<u8>,
    endpoint: String,
    ca: Vec<u8>,
    generation: String,
}
fn render(
    r: &impl StateReader,
    db: &rusqlite::Connection,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
    attempt: &str,
    token: &str,
) -> Result<Prepared, LabError> {
    lab_core::validate_digest(token)?;
    let t: olmo::NativeTask = row(r, &format!("olmo_native_task:{attempt}"))?;
    let st = &t.stage;
    let (_, e) = ex::execution(r, &st.execution_id)?;
    let (_, active) =
        activation::current(r)?.ok_or_else(|| invalid("Current OLMo activation absent"))?;
    if !st.role.numerical()
        || st.attempt_id != attempt
        || active.activation_id != st.activation_id
        || e.current_attempt_id != attempt
        || e.hard_conflict
        || e.instrument_sha256.is_empty()
        || e.plan_sha256 != olmo::PLAN
        || e.request_sha256 != st.request_sha256
        || olmo::stage_use(r, &st.campaign_sha256, st.role)?.as_ref() != Some(st)
    {
        return Err(invalid("OLMo scope differs from the current paid start"));
    }
    let [activation::Capability::Olmo { campaign, .. }] = active.document.capabilities.as_slice()
    else {
        return Err(invalid("Current OLMo campaign missing"));
    };
    let resolved_campaign=lab_core::olmo_recovery::selected_campaign(r,&active.activation_id,campaign,st.role,attempt)?;
    let campaign=resolved_campaign.as_ref();
    let stage = &campaign.stages[&st.role];
    let sender = lab_core::decode_record_json(
        &archives
            .read(&stage.sender_release_sha256)
            .map_err(storage)?,
    )?;
    let deployment = &sender["deployment"];
    let (endpoint, _) = super::olmo_numerical::endpoint(deployment)?;
    let ca = archives
        .read(text(&deployment["publication_endpoint"], "ca_sha256")?)
        .map_err(storage)?;
    let worker = archives.read(olmo::WORKER).map_err(storage)?;
    let custody: core::NativeCreateCustody =
        row(r, &format!("native_checkpoint_create_custody:{attempt}"))?;
    let original: Value =
        serde_json::from_slice(&create::original(private, &custody.request, super::MAX_OLMO_CREATE_CUSTODY)?)
            .map_err(storage)?;
    let ticket = &original["ticket"];
    let claim = crate::read_receipt(db, &custody.claim_command_id)?
        .ok_or_else(|| invalid("Original OLMo claim missing"))?;
    let start = crate::read_receipt(db, &st.consumption_command_id)?
        .ok_or_else(|| invalid("Original OLMo start missing"))?;
    let parent_id = olmo::stage_id(&st.campaign_sha256, olmo::Role::Parent);
    let parent: olmo::Readback = row(r, &format!("olmo_stage_readback:{parent_id}"))?;
    let anchor: Value =
        serde_json::from_slice(&create::original(private, &parent.result, 1024 * 1024)?)
            .map_err(storage)?;
    if sender["deployment_sha256"] != stage.deployment_sha256
        || sender["generation"] != active.document.target_generation
        || sagrada_lab::sha256(&worker) != olmo::WORKER
        || campaign.worker_release_sha256 != olmo::WORKER
        || sagrada_lab::sha256(&ca) != deployment["publication_endpoint"]["ca_sha256"]
        || ticket["publication_endpoint_sha256"] != endpoint
        || ticket["role"] != json!(st.role)
        || ticket["claim_head"] != claim.head
        || ticket["runtime_sha256"] != anchor["runtime_sha256"]
        || ticket["parent_tensor_sha256"] != anchor["parent_tensor_sha256"]
        || ticket["request_sha256"] != st.request_sha256
        || ticket["deployment_sha256"] != stage.deployment_sha256
        || custody.consumption_sequence != t.consumption_sequence
        || custody.consumption_command_id != st.consumption_command_id
        || start.sequence != t.consumption_sequence
        || parent.stage.activation_id != active.activation_id
    {
        return Err(invalid(
            "OLMo scope differs from native create, claim, observed parent or installed sources",
        ));
    }
    let request = public(artifacts, &st.request_sha256)?;
    let mut originals = Vec::new();
    let mut total = 0;
    if e.grant_bindings.len() > 32 {
        return Err(invalid("OLMo numerical grant count"));
    }
    for g in &e.grant_bindings {
        let (index, granted) = science::scientific_grant(r, &g.grant_id)?;
        if !granted.active
            || index.version != g.version
            || granted.artifact_sha256 != g.artifact_sha256
            || granted.investigation_id != e.scientific_owner()?
        {
            return Err(invalid("OLMo scientific grant no longer held"));
        }
        lab_core::disclosure::require_disclosable(r, &g.artifact_sha256)?;
        let bytes = public(artifacts, &g.artifact_sha256)?;
        total += bytes.len();
        if bytes.len() as u64 != granted.size_bytes || total > 4 * 1024 * 1024 {
            return Err(invalid("OLMo scope input byte bound"));
        }
        originals.push(bytes);
    }
    let writer = if st.role == olmo::Role::Writer {
        None
    } else {
        let id = olmo::stage_id(&st.campaign_sha256, olmo::Role::Writer);
        let readback: olmo::Readback = row(r, &format!("olmo_stage_readback:{id}"))?;
        let attempt = &readback.stage.attempt_id;
        let task: olmo::NativeTask = row(r, &format!("olmo_native_task:{attempt}"))?;
        let receipts: olmo::PublicationReports =
            row(r, &format!("olmo_publication_receipt:{attempt}"))?;
        let [report] = receipts.reports.as_slice() else {
            return Err(invalid("Original writer has conflicting reports"));
        };
        let (_, producer) = ex::execution(r, &readback.stage.execution_id)?;
        if producer.hard_conflict
            || task.stage != readback.stage
            || task.sandbox_id != readback.sandbox_id
            || task.task_id != readback.task_id
            || receipts.sandbox_id != task.sandbox_id
            || receipts.task_id != task.task_id
            || readback.stage.activation_id != st.activation_id
            || !e
                .grant_bindings
                .iter()
                .any(|g| g.artifact_sha256 == readback.result.sha256)
        {
            return Err(invalid("Reader lacks physical writer report"));
        }
        Some(Writer {
            task,
            report: create::original(private, report, 1024 * 1024)?,
            result: create::original(artifacts, &readback.result, 1024 * 1024)?,
            command: public(artifacts, olmo::WRITER)?,
            readback,
        })
    };
    let w = writer.as_ref().map(|w| WriterOrigin {
        task: &w.task,
        report: &w.report,
        result: &w.result,
        command: &w.command,
        readback: &w.readback,
    });
    let verified_paths=crate::olmo_recovery_selection::paths(r,campaign,st.role)?;
    let packet = olmo_scope_packet::build_selected(&ScopeInputs {
        task: &t,
        claim_id: &claim.command_id,
        claim_head: &claim.head,
        start_head: &start.head,
        specification_sha256: &e.specification_sha256,
        parent_tensor_sha256: text(&anchor, "parent_tensor_sha256")?,
        runtime_sha256: text(&anchor, "runtime_sha256")?,
        publication_volume: &campaign.publication_volume_id,
        scientific_request: &request,
        worker_release: &worker,
        deployment,
        grant_originals: &originals,
        ca_pem: std::str::from_utf8(&ca).map_err(storage)?,
        token,
        writer: w,
    },verified_paths.as_ref())?;
    if packet.is_empty() || packet.len() > 768 * 1024 {
        return Err(invalid("OLMo private stdin packet too large"));
    }
    let decoded: Value = serde_json::from_slice(&packet).map_err(storage)?;
    let binding = text(&decoded["input"]["grant"], "binding_id")?.to_owned();
    Ok(Prepared {
        grant: olmo::PublicationGrant {
            schema: "olmo-rust-publication-grant/1".into(),
            task: t,
            packet: pin(&packet),
        },
        binding,
        packet,
        endpoint,
        ca,
        generation: active.document.target_generation,
    })
}
fn evidence(p: &Prepared) -> ex::Evidence {
    ex::Evidence::Sandbox {
        evidence: core::Evidence::OlmoGrant {
            grant: p.grant.clone(),
            binding_id: p.binding.clone(),
        },
    }
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    db: &rusqlite::Connection,
    a: &ArtifactStore,
    p: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<lab_core::Transition, LabError> {
    core::validate(c)?;
    let bytes = p
        .read(text(&c.payload, "packet_sha256")?)
        .map_err(storage)?;
    if bytes.len() > 768 * 1024 {
        return Err(invalid("OLMo replay packet size differs"));
    }
    let raw: Value = serde_json::from_slice(&bytes).map_err(storage)?;
    let source = render(
        r,
        db,
        a,
        p,
        archives,
        text(&c.payload, "attempt_id")?,
        text(&raw["publication"], "token")?,
    )?;
    if source.packet != bytes {
        return Err(invalid("OLMo replayed original packet differs"));
    }
    ex::decide(c, r, &evidence(&source))
}
#[cfg(target_os = "linux")]
impl Store {
    pub fn issue_olmo_scope(
        &mut self,
        attempt: &str,
        role: olmo::Role,
    ) -> Result<Receipt, LabError> {
        lab_core::validate_id(attempt)?;
        let task: olmo::NativeTask = row(
            &SqlReader(&self.connection),
            &format!("olmo_native_task:{attempt}"),
        )?;
        if task.stage.role != role || !role.numerical() {
            return Err(invalid("OLMo scope role differs from its task"));
        }
        let cmd = format!("olmo-scope-{}", sagrada_lab::sha256(attempt.as_bytes()));
        if let Some(r) = self.receipt(&cmd)? {
            return Ok(r);
        }
        let r = SqlReader(&self.connection);
        use std::io::Read;
        let mut nonce = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut rd| rd.read_exact(&mut nonce))
            .map_err(storage)?;
        let token = nonce.iter().map(|v| format!("{v:02x}")).collect::<String>();
        let src = render(
            &r,
            &self.connection,
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
            attempt,
            &token,
        )?;
        let t = &src.grant.task;
        let (ae, _) = ex::attempt(&r, attempt)?;
        let (_, active) =
            activation::current(&r)?.ok_or_else(|| invalid("OLMo current activation missing"))?;
        let listener = self
            .olmo_listener
            .as_ref()
            .ok_or_else(|| invalid("Original report TLS listener unavailable"))?;
        if listener.current(&active.activation_id, &src.generation, &src.endpoint)? != src.ca {
            return Err(invalid("OLMo serving CA differs from private bootstrap"));
        }
        let (pointer, _) =
            activation::current(&r)?.ok_or_else(|| invalid("OLMo current activation missing"))?;
        let c = Envelope {
            schema_version: 2,
            command_type: core::OLMO_SCOPE.into(),
            command_id: cmd,
            expected_head: None,
            preconditions: BTreeMap::from([
                (ae.key, ae.version),
                (pointer.key, pointer.version),
                (format!("olmo_native_task:{attempt}"), 1),
                (format!("olmo_publication_grant:{attempt}"), 0),
                (format!("olmo_publication_binding:{}", src.binding), 0),
            ]),
            payload: json!({"attempt_id":t.stage.attempt_id,"packet_sha256":src.grant.packet.sha256}),
        };
        let proof = evidence(&src);
        ex::decide(&c, &r, &proof)?;
        self.private_artifacts.put(&src.packet).map_err(storage)?;
        self.execute_bound(&c, None, None, Some(&proof))
    }
}
