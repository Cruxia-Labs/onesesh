//! Prepare credential-free create bytes for one original numerical claim.
//! The guest waits for a later, authenticated stdin bootstrap. This interface
//! cannot consume, send, provision credentials, or reopen a consumed attempt.
use super::{invalid, olmo_probe::Deployment};
use crate::{storage, SqlReader, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{activation, execution as ex, olmo, science, Envelope, LabError, StateReader};
use serde::Serialize;
use serde_json::{json, Value};
use std::{collections::BTreeSet, net::Ipv4Addr};

#[derive(Serialize)]
pub struct NumericalPreparation {
    pub(crate) effect: Value,
    pub(crate) workspace_id: String,
    pub(crate) hold: u64,
    schema: &'static str,
    role: olmo::Role,
    execution_id: String,
    attempt_id: String,
    claim_head: String,
    #[serde(skip_serializing_if="Option::is_none")]
    staged_worker_selection: Option<Value>,
    #[serde(skip)]
    staged_transport_profile: Option<String>,
    numerical_request_sha256: String,
    instrument_sha256: String,
    deployment_sha256: String,
    parent_tensor_sha256: String,
    runtime_sha256: String,
    publication_endpoint_sha256: String,
    sandbox_create_base64: String,
    sandbox_create_sha256: String,
    dispatch_authorized: bool,
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str()
        .ok_or_else(|| invalid("Missing OLMo preparation field"))
}

pub(crate) fn endpoint(d: &Value) -> Result<(String, String), LabError> {
    let ep = &d["publication_endpoint"];
    let expected: BTreeSet<_> = ["host", "port", "ca_sha256", "timeout_seconds"]
        .into_iter()
        .collect();
    let keys: BTreeSet<_> = ep
        .as_object()
        .ok_or_else(|| invalid("Reviewed TLS publication endpoint missing"))?
        .keys()
        .map(String::as_str)
        .collect();
    let host = text(ep, "host")?;
    let valid_label = |v: &str| {
        !v.is_empty()
            && v.len() <= 63
            && !v.starts_with('-')
            && !v.ends_with('-')
            && v.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    if keys != expected
        || host.len() > 253
        || !host.contains('.')
        || !host.split('.').all(valid_label)
        || !ep["port"]
            .as_u64()
            .is_some_and(|p| (1..=65535).contains(&p))
        || !ep["timeout_seconds"]
            .as_u64()
            .is_some_and(|t| (1..=120).contains(&t))
    {
        return Err(invalid("OLMo TLS endpoint selection invalid"));
    }
    lab_core::validate_digest(text(ep, "ca_sha256")?)?;
    let cidr = text(d, "publication_ipv4_cidr")?;
    let ip: Ipv4Addr = cidr
        .strip_suffix("/32")
        .ok_or_else(|| invalid("One explicit TLS receiver address required"))?
        .parse()
        .map_err(|_| invalid("OLMo TLS receiver must have one selected IPv4 address"))?;
    if ip.is_unspecified()
        || ip.is_loopback()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.is_link_local()
        || format!("{ip}/32") != cidr
    {
        return Err(invalid("OLMo publication network selection invalid"));
    }
    Ok((
        sagrada_lab::sha256(&lab_core::canonical_record_bytes(ep)?),
        cidr.into(),
    ))
}
fn render(
    d: &Value,
    role: olmo::Role,
    effect: &Value,
    numerical: &str,
    parent: &str,
    runtime: &str,
) -> Result<(String, Vec<u8>), LabError> {
    if !matches!(
        role,
        olmo::Role::Writer | olmo::Role::ReadUpdate2 | olmo::Role::ReadUpdate3
    ) || d["schema"] != "olmo-gpu-stage-deployment/1"
        || d["role"] != role.label()
        || d["worker_release_sha256"] != olmo::WORKER
        || d["image_manifest_sha256"] != olmo::WORKER_IMAGE
        || d["worker_uid"] != 10001
        || d["worker_gid"] != 10001
        || d["runtime"] != "gvisor"
        || d["no_new_privileges"] != true
        || d["requires_independent_readback"] != true
    {
        return Err(invalid("OLMo numerical stage identity differs"));
    }
    for pin in [numerical, parent, runtime, text(effect, "claim_head")?] {
        lab_core::validate_digest(pin)?;
    }
    let (endpoint, cidr) = endpoint(d)?;
    let selected = lab_core::canonical_record_bytes(d)?;
    let name = sagrada_lab::sha256(&lab_core::canonical_record_bytes(
        &json!({"effect":effect,"deployment_sha256":sagrada_lab::sha256(&selected),
            "numerical_request_sha256":numerical,"parent_tensor_sha256":parent,"runtime_sha256":runtime}),
    )?);
    let shape:Deployment=serde_json::from_value(json!({"schema":"olmo-gpu-stage-deployment/1","request_sha256":numerical,
        "workspace_id":d["workspace_id"],"app_id":d["app_id"],"image_id":d["image_id"],"image_manifest_sha256":d["image_manifest_sha256"],
        "worker_release_sha256":d["worker_release_sha256"],"volumes":d["volumes"],"gpu":d["gpu"],"cpu_milli":d["cpu_milli"],
        "memory_mib":d["memory_mib"],"timeout_seconds":d["timeout_seconds"],"reservation_nano_usd":d["reservation_nano_usd"]})).map_err(storage)?;
    let reader = role != olmo::Role::Writer;
    let mut args = Vec::new();
    if reader {
        args.extend(["/opt/venv/bin/python", "-I", "-S", "-B", "-c",
            include_str!("../../../../src/research_lab/olmo_reader_workspace.py")]);
    }
    args.extend([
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
        "-c",
        include_str!("../../../../src/research_lab/olmo_numerical_guest.py"),
        role.label(),
        text(effect, "execution_id")?,
        text(effect, "attempt_id")?,
        text(effect, "claim_command_id")?,
        text(effect, "claim_head")?,
        numerical,
        &endpoint,
        parent,
        runtime,
    ]);
    let wire = shape.render(&name, &args, (!reader).then_some(false), reader, Some(&cidr));
    if wire.len() > 8192 {
        return Err(invalid("Numerical create exceeds the native evidence limit"));
    }
    Ok((endpoint, wire))
}
impl Store {
    pub fn prepare_olmo_numerical(
        &self,
        claim: &Envelope,
        role: olmo::Role,
    ) -> Result<NumericalPreparation, LabError> {
        lab_core::validate_envelope(claim)?;
        let reader = SqlReader(&self.connection);
        let attempt = text(&claim.payload, "attempt_id")?;
        let worker = text(&claim.payload, "worker_id")?;
        let record = self
            .receipt(&claim.command_id)?
            .ok_or_else(|| invalid("OLMo numerical claim missing"))?;
        if record.request_hash != lab_core::request_hash(claim)?
            || claim.command_type != "attempt.claim"
            || record.outcome["worker_id"] != worker
        {
            return Err(invalid("Original OLMo numerical claim required"));
        }
        selection(
            &reader,
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
            &self.info()?.generation,
            &record,
            attempt,
            role,
            ex::AttemptStatus::Dispatching,
        )
    }
}
pub(super) fn selection(
    reader: &impl StateReader,
    artifacts: &lab_artifacts::ArtifactStore,
    private: &lab_artifacts::ArtifactStore,
    archives: &lab_artifacts::ArchiveStore,
    generation: &str,
    record: &crate::Receipt,
    attempt: &str,
    role: olmo::Role,
    status: ex::AttemptStatus,
) -> Result<NumericalPreparation, LabError> {
    let worker = text(&record.outcome, "worker_id")?;
    let consumption = format!("olmo-{}-start-{attempt}", role.label());
    if record.outcome
        != json!({"attempt_id":attempt,"worker_id":worker,"status":"dispatching","dispatch_authorized":false,"external_outcome":"unresolved"})
    {
        return Err(invalid("Original OLMo numerical claim outcome differs"));
    }
    let (_, a) = ex::attempt(reader, attempt)?;
    let (_, e) = ex::execution(reader, &a.execution_id)?;
    fn guest_id(value: &str, prefix: &str) -> bool {
        value.strip_prefix(prefix).is_some_and(|h| {
            h.len() == 32
                && h.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    }
    if !guest_id(&e.execution_id, "exec_") || !guest_id(attempt, "attempt_") {
        return Err(invalid("The installed OLMo guest requires exec_ and attempt_ identifiers with 32 lowercase hexadecimal digits"));
    }
    let binding = activation::execution_binding(reader, &e)?
        .ok_or_else(|| invalid("OLMo numerical purpose missing"))?;
    let (_, active) =
        activation::require_active(reader)?.ok_or_else(|| invalid("OLMo activation inactive"))?;
    let [activation::Capability::Olmo { campaign, .. }] = active.document.capabilities.as_slice()
    else {
        return Err(invalid("No OLMo campaign"));
    };
    let resolved_campaign=lab_core::olmo_recovery::selected_campaign(reader,&active.activation_id,campaign,role,attempt)?;
    let campaign=resolved_campaign.as_ref();
    if a.status != status
        || a.worker_id.as_deref() != Some(worker)
        || a.consumption_command_id.as_deref()
            != match status {
                ex::AttemptStatus::Dispatching => None,
                ex::AttemptStatus::StartConsumed => Some(consumption.as_str()),
                _ => return Err(invalid("Invalid numerical stage status")),
            }
        || e.hard_conflict
        || e.current_attempt_id != attempt
        || e.resource_class != ex::ResourceClass::Gpu
        || e.plan_sha256 != olmo::PLAN
        || !matches!(binding.effect.effect,activation::Effect::Olmo{role:owned,..} if owned==role)
        || binding.activation.activation_id != active.activation_id
        || !matches!(
            role,
            olmo::Role::Writer | olmo::Role::ReadUpdate2 | olmo::Role::ReadUpdate3
        )
        || e.ledger.nominal_reservation() != e.reservation_nano_usd
    {
        return Err(invalid("OLMo numerical claim or role is no longer current"));
    }
    let get = |k: &str| {
        reader
            .entity(k)?
            .ok_or_else(|| invalid("OLMo physical predecessor or worker ownership missing"))
    };
    if get(&format!("worker:{worker}"))?.data["active_attempt_id"] != attempt
        || get("resource_capacity:gpu")?.data["active_attempt_ids"] != json!([attempt])
    {
        return Err(invalid("OLMo numerical claim lost its worker or GPU slot"));
    }
    let mut grant_originals = Vec::new();
    let mut original_bytes = 0usize;
    if e.grant_bindings.len() > 32 {
        return Err(invalid("Too many OLMo scope objects"));
    }
    for g in &e.grant_bindings {
        let (row, granted) = science::scientific_grant(reader, &g.grant_id)?;
        if !granted.active
            || row.version != g.version
            || granted.investigation_id != e.scientific_owner()?
            || granted.artifact_sha256 != g.artifact_sha256
        {
            return Err(invalid("OLMo numerical grant changed"));
        }
        if granted.size_bytes > 1024 * 1024 {
            return Err(invalid("OLMo numerical grant too large"));
        }
        let raw = artifacts.read(&g.artifact_sha256).map_err(storage)?;
        if raw.len() as u64 != granted.size_bytes {
            return Err(invalid("OLMo numerical input size differs"));
        }
        original_bytes += raw.len();
        if original_bytes > 4 * 1024 * 1024 {
            return Err(invalid("OLMo numerical originals exceed scope size"));
        }
        grant_originals.push(raw);
    }
    let campaign_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(
        &serde_json::to_value(campaign).map_err(storage)?,
    )?);
    let closed = |r: olmo::Role| -> Result<olmo::Readback, LabError> {
        let id = olmo::stage_id(&campaign_sha, r);
        let data: olmo::Readback =
            serde_json::from_value(get(&format!("olmo_stage_readback:{id}"))?.data)
                .map_err(storage)?;
        let prior = olmo::stage_use(reader, &campaign_sha, r)?;
        if prior.as_ref() != Some(&data.stage) || data.stage.activation_id != active.activation_id {
            return Err(invalid("OLMo predecessor differs"));
        }
        Ok(data)
    };
    let parent = closed(olmo::Role::Parent)?;
    if role != olmo::Role::Writer {
        let writer = closed(olmo::Role::Writer)?;
        let (_, producer) = ex::execution(reader, &writer.stage.execution_id)?;
        let reports: olmo::PublicationReports = serde_json::from_value(
            get(&format!(
                "olmo_publication_receipt:{}",
                writer.stage.attempt_id
            ))?
            .data,
        )
        .map_err(storage)?;
        if producer.hard_conflict
            || reports.reports.len() != 1
            || reports.sandbox_id != writer.sandbox_id
            || reports.task_id != writer.task_id
        {
            return Err(invalid(
                "Original writer has conflicting reports or physical attribution",
            ));
        }
        if !e
            .grant_bindings
            .iter()
            .any(|g| g.artifact_sha256 == writer.result.sha256)
        {
            return Err(invalid("Reader lacks physical writer original"));
        }
    }
    let p: Value = serde_json::from_slice(&private.read(&parent.result.sha256).map_err(storage)?)
        .map_err(storage)?;
    let tensor = text(&p, "parent_tensor_sha256")?;
    let runtime = text(&p, "runtime_sha256")?;
    let stage = &campaign.stages[&role];
    let sender: Value = serde_json::from_slice(
        &archives
            .read(&stage.sender_release_sha256)
            .map_err(storage)?,
    )
    .map_err(storage)?;
    let deployment = &sender["deployment"];
    let request = artifacts.read(&e.request_sha256).map_err(storage)?;
    let verified_paths=crate::olmo_recovery_selection::paths(reader,campaign,role)?;
    crate::olmo_scope_packet::verify_selected_paths(
        role,
        &request,
        deployment,
        &grant_originals,
        &e.execution_id,
        attempt,
        verified_paths.as_ref(),
    )?;
    if sender["deployment_sha256"] != stage.deployment_sha256
        || e.reservation_nano_usd != stage.reservation_nano_usd
    {
        return Err(invalid("OLMo numerical stage selection differs"));
    }
    let effect = json!({"authority_generation":generation,"execution_id":e.execution_id,"attempt_id":attempt,
            "worker_id":worker,"claim_command_id":record.command_id,"claim_head":record.head,
            "consumption_command_id":format!("olmo-{}-start-{attempt}",role.label())});
    if campaign.recovery_enrollment_sha256.is_some()!=deployment.get("staged_transport_sha256").is_some() {
        return Err(invalid("Selected numerical campaign and stage transport differ"));
    }
    let (ep,wire,staged_worker_selection)=if deployment.get("staged_transport_sha256").is_some() {
        let selection=crate::olmo_recovery_selection::staged_selection(reader,artifacts,campaign,role,attempt)?;
        let (ep,_)=endpoint(deployment)?;
        let numeric=json!({"request":e.request_sha256,"parent":tensor,"runtime":runtime});
        let wire=super::staged_transport::render(deployment,role.label(),&effect,&selection,Some(&numeric))?;
        (ep,wire,Some(selection))
    }else{
        let (ep,wire)=render(deployment,role,&effect,&e.request_sha256,tensor,runtime)?;
        (ep,wire,None)
    };
    Ok(NumericalPreparation {
        staged_transport_profile: deployment["staged_transport_sha256"].as_str().map(str::to_owned),
        staged_worker_selection,
        effect,
        workspace_id: campaign.workspace_id.clone(),
        hold: u64::try_from(e.reservation_nano_usd.get()).map_err(storage)?,
        schema: "olmo-numerical-preparation/1",
        role,
        execution_id: e.execution_id,
        attempt_id: attempt.into(),
        claim_head: record.head.clone(),
        numerical_request_sha256: e.request_sha256,
        instrument_sha256: e.instrument_sha256,
        deployment_sha256: stage.deployment_sha256.clone(),
        parent_tensor_sha256: tensor.into(),
        runtime_sha256: runtime.into(),
        publication_endpoint_sha256: ep,
        sandbox_create_sha256: sagrada_lab::sha256(&wire),
        sandbox_create_base64: STANDARD.encode(wire),
        dispatch_authorized: false,
    })
}
impl NumericalPreparation {
    pub(crate) fn transport(&self) -> Result<(Value, Vec<u8>), LabError> {
        let mut ticket = self.effect.clone();
        if let Some(selection)=&self.staged_worker_selection {
            ticket["staged_transport_sha256"]=json!(&self.staged_transport_profile);
            ticket["staged_worker_selection"]=selection.clone();
        }
        for (k, v) in [
            ("role", json!(self.role)),
            ("workspace_id", json!(self.workspace_id)),
            ("reservation_nano_usd", json!(self.hold)),
            ("instrument_sha256", json!(self.instrument_sha256)),
            ("deployment_sha256", json!(self.deployment_sha256)),
            ("request_sha256", json!(self.numerical_request_sha256)),
            ("parent_tensor_sha256", json!(self.parent_tensor_sha256)),
            ("runtime_sha256", json!(self.runtime_sha256)),
            (
                "publication_endpoint_sha256",
                json!(self.publication_endpoint_sha256),
            ),
        ] {
            ticket[k] = v;
        }
        let wire = STANDARD
            .decode(&self.sandbox_create_base64)
            .map_err(storage)?;
        if sagrada_lab::sha256(&wire) != self.sandbox_create_sha256 {
            return Err(invalid("OLMo numerical wire changed"));
        }
        Ok((ticket, wire))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn numeric_render_matches_pinned_modal_sdk_for_every_workload_role() {
        let mut d = json!({"schema":"olmo-gpu-stage-deployment/1","workspace_id":"ac-fixture","app_id":"ap-fixture",
            "image_id":"im-fixture","image_manifest_sha256":olmo::WORKER_IMAGE,"worker_release_sha256":olmo::WORKER,
            "volumes":{"assets":"vo-assets","scratch":"vo-scratch","publication":"vo-publication"},
            "gpu":"L40S","cpu_milli":4000,"memory_mib":65536,"timeout_seconds":600,"reservation_nano_usd":1500000000,
            "worker_uid":10001,"worker_gid":10001,"no_new_privileges":true,"runtime":"gvisor","requires_independent_readback":true,
            "publication_endpoint":{"host":"reports.example.test","port":443,"ca_sha256":"1".repeat(64),"timeout_seconds":30},
            "publication_ipv4_cidr":"192.0.2.10/32"});
        let mut e = json!({"authority_generation":"fixture","execution_id":"exec","attempt_id":"attempt","worker_id":"worker",
            "claim_command_id":"claim","claim_head":"2".repeat(64)});
        for (role, expected) in [
            (
                olmo::Role::Writer,
                "9395f683150ad83b26eaa9ba79648631e77643281c6a075ee736709699bf3fad",
            ),
            (
                olmo::Role::ReadUpdate2,
                "7cc36fef5d169817cccc2eff5d9bc192fe67f7daf573a43c39497d6aa9600658",
            ),
            (
                olmo::Role::ReadUpdate3,
                "00427a013ed2b81397bb33e366561af7cba9d4a29805e4bba475d895d479c5bb",
            ),
        ] {
            d["role"] = json!(role.label());
            e["consumption_command_id"] = json!(format!("olmo-{}-start-attempt", role.label()));
            let (_, wire) = render(
                &d,
                role,
                &e,
                &"3".repeat(64),
                &"4".repeat(64),
                &"5".repeat(64),
            )
            .unwrap();
            assert_eq!(sagrada_lab::sha256(&wire), expected);
            assert!(wire.len() <= 8192);
        }
        for invalid in [
            "0.0.0.0/0",
            "192.0.2.0/24",
            "127.0.0.1/32",
            "169.254.169.254/32",
        ] {
            d["publication_ipv4_cidr"] = json!(invalid);
            assert!(endpoint(&d).is_err());
        }
    }
}

#[cfg(target_os = "linux")]
pub enum NumericalStart {
    Retained(crate::Receipt),
    Fresh {
        receipt: crate::Receipt,
        permit: NumericalPermit,
    },
}
#[cfg(target_os = "linux")]
pub struct NumericalPermit {
    pub(crate) start: crate::execution::StartPermit,
    pub(crate) command: Envelope,
    pub(crate) receipt: crate::Receipt,
    pub(crate) ticket: Value,
    pub(crate) wire: Vec<u8>,
}
#[cfg(target_os = "linux")]
impl NumericalPermit {
    pub fn send(
        self,
        store: &mut Store,
        socket: &super::native_socket::OlmoProbeSocket,
    ) -> Result<lab_artifacts::ArtifactRef, LabError> {
        if self.ticket["role"] != json!(socket.role())
            || self.ticket["deployment_sha256"] != socket.deployment_sha256()
        {
            return Err(invalid("Original numerical sender role differs"));
        }
        let (_, active) = activation::current(&SqlReader(&store.connection))?
            .ok_or_else(|| invalid("OLMo active sender selection missing"))?;
        store
            .olmo_listener
            .as_ref()
            .ok_or_else(|| invalid("OLMo encrypted report listener inactive"))?
            .for_admission(
                &active.activation_id,
                &active.document.target_generation,
                text(&self.ticket, "publication_endpoint_sha256")?,
            )?;
        self.start.send_olmo_original(
            store,
            socket,
            &self.ticket,
            &self.wire,
            self.command,
            self.receipt,
        )
    }
}
