//! Single authorized private registry import. The bootstrap owner stages a
//! read-only projection after checking the original AWS and dashboard records.
//! Reopen the separate native publication and the actual earlier Modal ACKs.
use super::*;

pub(crate) const JOINT: &str = "d80b92c49b58a878414da8fd4ac9e81cb11f969c3b7f197e36e6f195c9b35958";
const WORKSPACE: &str = "1cfc6fc14f3c9d3096b3fb9eae6bb3ed6781c4c4fdf7c7c5f98aa11f53c277b7";
const BASELINE: &str = "7e29cd87818978dffd9d2a0eb6232862bcb1a6afbe78a607accfda794c0e8067";
const GATE: &str = "/etc/research-lab/olmo-modal-import-v2/eligibility.json";
pub(crate) const APP: &str = "research-lab-olmo-alpha-import-v1";
pub(crate) fn stage(op: core::Operation) -> (&'static str, i64) {
    match op {
        core::Operation::AppCreate => ("app", 10_000_000),
        core::Operation::RegistrySecretEnroll => ("secret", 10_000_000),
        core::Operation::ImageBuildImport => ("image", 2_980_000_000),
    }
}
pub(super) fn ids(op: core::Operation) -> (String, String) {
    let (name, _) = stage(op);
    (
        format!("olmo-import-{}-{name}", &JOINT[..24]),
        format!("olmo-import-{}-{name}-attempt", &JOINT[..24]),
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Gate {
    profile: String,
    publication_attempt_id: String,
    publication: PublishedRegistrySource,
    joint_budget_binding_sha256: String,
    baseline_policy_sha256: String,
    restored_original_sha256: String,
    restored_unix_seconds: u64,
    issued_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    holder_sha256: String,
    registry_credential_sha256: String,
    credential_enrollment_sha256: String,
    principal_sha256: String,
    workspace_id_sha256: String,
    billing_attribution_sha256: String,
    import_reserve_nano_usd: u64,
}
pub(super) struct Guard {
    held: RootFile,
    value: Gate,
    app: Option<String>,
    registry: Option<RegistrySecretData>,
}
fn no() -> LabError {
    refused("qualified OLmo publication, fresh pull credential and joint import budget required")
}
impl Gate {
    fn check(&self) -> Result<(), LabError> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| no())?
            .as_secs();
        if self.profile != "fixed_olmo_modal_import_eligibility_v2"
            || self.joint_budget_binding_sha256 != JOINT
            || self.workspace_id_sha256 != WORKSPACE
            || self.baseline_policy_sha256 != BASELINE
            || self.publication.manifest_sha256
                != OLMO_REGISTRY_IMAGE.split_once("@sha256:").ok_or_else(no)?.1
            || self.registry_credential_sha256 == self.publication.push_credential_sha256
            || !(self.restored_unix_seconds < self.issued_unix_seconds
                && self.issued_unix_seconds <= now
                && now < self.valid_until_unix_seconds)
            || self.import_reserve_nano_usd != 3_000_000_000
        {
            return Err(no());
        }
        for h in [
            &self.billing_attribution_sha256,
            &self.holder_sha256,
            &self.registry_credential_sha256,
            &self.restored_original_sha256,
            &self.principal_sha256,
            &self.credential_enrollment_sha256,
        ] {
            lab_core::validate_digest(h)?;
        }
        Ok(())
    }
}
#[cfg(target_os = "linux")]
fn previous(store: &Store, op: core::Operation) -> Result<ProvisioningObjectSnapshot, LabError> {
    let (exec, att) = ids(op);
    let mut q=store.connection.prepare("SELECT data_json FROM entities WHERE kind='reserved_paid_observation' AND json_extract(data_json,'$.execution_id')=?1 AND json_extract(data_json,'$.attempt_id')=?2 AND json_extract(data_json,'$.read_id') IS NULL LIMIT 2").map_err(storage)?;
    let mut rows = q.query(rusqlite::params![exec, att]).map_err(storage)?;
    let row = rows
        .next()
        .map_err(storage)?
        .ok_or_else(no)?
        .get::<_, String>(0)
        .map_err(storage)?;
    if rows.next().map_err(storage)?.is_some() {
        return Err(no());
    }
    let obs: core::Observation = serde_json::from_str(&row).map_err(storage)?;
    if obs.outcome != core::Outcome::Completed {
        return Err(no());
    }
    store.capture_provisioning_object(&obs.observation_id)
}
pub(super) fn capture(
    store: &Store,
    e: &ex::ExecutionData,
    attempt: &str,
) -> Result<Option<Guard>, LabError> {
    if !e.execution_id.starts_with("olmo-import-") {
        return Ok(None);
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (store, attempt);
        Err(no())
    }
    #[cfg(target_os = "linux")]
    {
        let op = e.provisioning.as_ref().ok_or_else(no)?.operation;
        let (expected, first) = ids(op);
        if e.execution_id != expected
            || attempt != first
            || e.first_attempt_id != first
            || e.budget_id != "legacy"
            || !(1..=stage(op).1).contains(&e.reservation_nano_usd.get())
        {
            return Err(no());
        }
        let (held, raw) = fixed(Path::new(GATE), CONTROL)?;
        let g: Gate = decode(&raw, CONTROL)?;
        g.check()?;
        let reader = SqlReader(&store.connection);
        let binding = lab_core::activation::execution_binding(&reader, e)?.ok_or_else(no)?;
        if let Some(lab_core::activation::PolicySelection::Import(selected)) = &binding.policy_selection {
            if core::digest(&selected.eligibility)? != hash(&raw) || selected.execution() != expected {
                return Err(no());
            }
        }
        let (_, paid) = core::enrollment(
            &SqlReader(&store.connection),
            &e.provisioning.as_ref().ok_or_else(no)?.enrollment_id,
        )?;
        let (cost_held, cost_raw) =
            fixed(Path::new(crate::provisioning_cost::OLMO_POLICY_PATH), 256 * 1024)?;
        let cost: crate::provisioning_cost::PolicyDocument = decode(&cost_raw, 256 * 1024)?;
        if hash(&cost_raw) != paid.document.cost_policy_sha256
            || cost.provider_contract_sha256 != hash(&raw)
            || cost.allocation_sha256 != JOINT
            || paid.document.valid_until_unix_seconds > g.valid_until_unix_seconds
        {
            return Err(no());
        }
        cost_held.check()?;
        let pubsrc = store.olmo_published_registry_source(&g.publication_attempt_id)?;
        if pubsrc != g.publication {
            return Err(no());
        }
        let app = if op != core::Operation::AppCreate {
            Some(
                previous(store, core::Operation::AppCreate)?
                    .app_reference()?
                    .app_id,
            )
        } else {
            None
        };
        let registry = if op == core::Operation::ImageBuildImport {
            Some(
                previous(store, core::Operation::RegistrySecretEnroll)?
                    .registry_secret()?
                    .data,
            )
        } else {
            None
        };
        Ok(Some(Guard {
            held,
            value: g,
            app,
            registry,
        }))
    }
}
impl Guard {
    pub(super) fn current(&self) -> Result<(), LabError> {
        self.held.check()?;
        self.value.check()
    }
    pub(super) fn check(
        &self,
        p: &InputPackage,
        i: &core::Instrument,
        q: &core::Request,
        c: &RpcConfig,
    ) -> Result<(), LabError> {
        self.held.check()?;
        self.value.check()?;
        if !c.olmo_registry() || hash(i.purpose.workspace_id.as_bytes()) != WORKSPACE {
            return Err(no());
        }
        match &q.declaration {
            core::Declaration::AppCreate {
                app_name,
                environment_name,
            } if app_name == APP && environment_name == "main" => {}
            core::Declaration::RegistrySecretEnroll { app_id, .. }
                if Some(app_id) == self.app.as_ref() =>
            {
                let secret = p.credential.as_ref().ok_or_else(no)?;
                if hash(&encode(secret)?) != self.value.holder_sha256
                    || secret.selected.credential_sha256 != self.value.registry_credential_sha256
                    || secret.selected.credential_enrollment_sha256
                        != self.value.credential_enrollment_sha256
                    || secret.selected.principal_sha256 != self.value.principal_sha256
                    || secret.selected.expires_unix_seconds < self.value.valid_until_unix_seconds
                {
                    return Err(no());
                }
            }
            core::Declaration::ImageBuildImport { app_id, .. }
                if Some(app_id) == self.app.as_ref() =>
            {
                let original = self.registry.as_ref().ok_or_else(no)?;
                if encode(original)? != encode(p.registry_secret.as_ref().ok_or_else(no)?)? {
                    return Err(no());
                }
            }
            _ => return Err(no()),
        }
        Ok(())
    }
}

impl Store {
    /// A fresh scope and its reservation reopen the exact protected gate and native
    /// source. A replay uses the committed selection and never needs a current key.
    pub(crate) fn check_selected_olmo_import(
        &self, selection: &lab_core::olmo_import_policy::Selection,
    ) -> Result<(),LabError> {
        #[cfg(not(target_os = "linux"))]
        { let _ = selection; Err(no()) }
        #[cfg(target_os = "linux")]
        {
            let (held, raw) = fixed(Path::new(GATE), CONTROL)?;
            let g: Gate = decode(&raw, CONTROL)?;
            g.check()?;
            if core::digest(&selection.eligibility)? != hash(&raw)
                || self.olmo_published_registry_source(&g.publication_attempt_id)? != g.publication {
                return Err(no());
            }
            let (cost_held, cost_raw) = fixed(Path::new(crate::provisioning_cost::OLMO_POLICY_PATH), 256 * 1024)?;
            let cost: crate::provisioning_cost::PolicyDocument = decode(&cost_raw, 256 * 1024)?;
            let (_, paid) = core::enrollment(&SqlReader(&self.connection), &selection.enrollment_id)?;
            if cost.provider_contract_sha256 != hash(&raw) || cost.allocation_sha256 != JOINT
                || paid.document.cost_policy_sha256 != hash(&cost_raw) || cost.declaration != selection.declaration {
                return Err(no());
            }
            match &selection.declaration {
                core::Declaration::AppCreate { .. } => (),
                core::Declaration::RegistrySecretEnroll { app_id, .. } => {
                    if previous(self, core::Operation::AppCreate)?.app_reference()?.app_id != *app_id { return Err(no()); }
                },
                core::Declaration::ImageBuildImport { app_id, registry_secret_enrollment_sha256, .. } => {
                    let secret = previous(self, core::Operation::RegistrySecretEnroll)?;
                    if previous(self, core::Operation::AppCreate)?.app_reference()?.app_id != *app_id
                        || registry_secret_enrollment_sha256.as_deref() != Some(secret.observation.enrollment_id.as_str()) {
                        return Err(no());
                    }
                    secret.registry_secret()?;
                },
            }
            cost_held.check()?;
            held.check()
        }
    }

    /// Project the actual App ID from this fixed import's unique original, after
    /// independently verifying the private sidecar result and committed attempt.
    #[cfg(target_os = "linux")]
    pub fn olmo_import_app(&self) -> Result<serde_json::Value, LabError> {
        let object = previous(self, core::Operation::AppCreate)?;
        let observation = object.observation.clone();
        let (_, attempt) = ex::attempt(&SqlReader(&self.connection), &observation.attempt_id)?;
        if attempt.collection_id.as_deref() != Some(observation.observation_id.as_str()) {
            return Err(no());
        }
        let (instrument, request, id) = object.verified()?;
        if instrument.purpose.operation != core::Operation::AppCreate
            || hash(instrument.purpose.workspace_id.as_bytes()) != WORKSPACE
            || !matches!(request.declaration, core::Declaration::AppCreate { app_name, environment_name }
                  if app_name == APP && environment_name == "main") {
            return Err(no());
        }
        Ok(serde_json::json!({"app_id":id,"app_name":APP,"environment":"main",
            "observation_id":observation.observation_id,"workspace_id_sha256":WORKSPACE}))
    }

    /// Read the exact terminal image reference. This performs no provider or
    /// billing operation, and works after the original credential expires.
    pub fn olmo_imported_image(&self, observation_id: &str) -> Result<String, LabError> {
        let receipt = self.olmo_image_receipt(observation_id)?;
        receipt["image_id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(no)
    }
    pub fn olmo_image_receipt(&self, observation_id: &str) -> Result<serde_json::Value, LabError> {
        let project = |image: String, reads: usize| {
            serde_json::json!({
                "observation_id":observation_id,"image_id":image,"image_mutation_acknowledgements":1,
                "selected_terminal_stream_responses":reads,"cache_disposition":null,"cost_established_by_receipt":false
            })
        };
        if observation_id == lab_core::olmo_image_cpu::OBSERVATION {
            return super::olmo_status::cpu::runnable_receipt(self);
        }
        if observation_id == lab_core::olmo_import_archive::OBSERVATION {
            let count = super::olmo_status::archive::terminal_frames(self)?;
            return Ok(project(lab_core::olmo_import_status::IMAGE.into(), count));
        }
        if observation_id == lab_core::olmo_import_status::OBSERVATION {
            let count = super::olmo_status::terminal_frames(self)?;
            return Ok(project(lab_core::olmo_import_status::IMAGE.into(), count));
        }
        let reader = SqlReader(&self.connection);
        let o = core::observation(&reader, observation_id)?;
        let (exec, attempt) = ids(core::Operation::ImageBuildImport);
        if (o.execution_id.as_str(), o.attempt_id.as_str()) != (exec.as_str(), attempt.as_str())
            || o.outcome != core::Outcome::Completed
        {
            return Err(no());
        }
        let (_, current) = ex::attempt(&reader, &attempt)?;
        if current.collection_id.as_deref() != Some(observation_id) {
            return Err(no());
        }
        let (_, e) = ex::execution(&reader, &exec)?;
        let q: core::Request = decode(
            &self.artifacts.read(&e.request_sha256).map_err(storage)?,
            PACKAGE,
        )?;
        let core::Declaration::ImageBuildImport {
            source: core::ImageSource::Registry { repository_digest },
            ..
        } = &q.declaration
        else {
            return Err(no());
        };
        if repository_digest != OLMO_REGISTRY_IMAGE {
            return Err(no());
        }
        if o.read_id.is_none() {
            return self
                .capture_provisioning_object(observation_id)?
                .verified()
                .map(|(_, _, id)| project(id, 0));
        }
        let id = o.read_id.as_ref().ok_or_else(no)?;
        let row = self
            .entity(&format!("reserved_paid_image_read:{id}"))?
            .ok_or_else(no)?;
        let d: core::ImageReadData = serde_json::from_value(row.data).map_err(storage)?;
        let original = core::observation(&reader, &d.original_observation_id)?;
        if d.read_id != *id
            || d.observation_id.as_deref() != Some(observation_id)
            || d.original_receipt != original.receipt
            || original.read_id.is_some()
            || original.outcome != core::Outcome::Uncertain
            || original.attempt_id != attempt
            || original.consumption_command_id != o.consumption_command_id
            || original.request_sha256 != e.request_sha256
            || d.execution_id != exec
            || d.attempt_id != attempt
        {
            return Err(no());
        }
        let arcs = &self.private_archives;
        let manifest: ReceiptManifest = decode(&exact(arcs, &o.receipt, CONTROL)?, CONTROL)?;
        let original_manifest: ReceiptManifest =
            decode(&exact(arcs, &original.receipt, CONTROL)?, CONTROL)?;
        let src: SourceOriginal = decode(
            &exact(arcs, &manifest.source, 8 * 1024 * 1024)?,
            8 * 1024 * 1024,
        )?;
        let sc: SidecarConfig = decode(&src.sidecar_config.bytes(PACKAGE)?, PACKAGE)?;
        let osrc: SourceOriginal = decode(
            &exact(arcs, &original_manifest.source, 8 * 1024 * 1024)?,
            8 * 1024 * 1024,
        )?;
        if !sc.rpc.olmo_registry()
            || osrc.runtime != src.runtime
            || osrc.selector != src.selector
            || osrc.sidecar_config != src.sidecar_config
        {
            return Err(no());
        }
        retained_phases(arcs, &original_manifest, &osrc, &sc)?;
        retained_phase_sequence(arcs, &manifest, &src, &sc, "observe")?;
        let i: core::Instrument = decode(
            &self.artifacts.read(&e.instrument_sha256).map_err(storage)?,
            PACKAGE,
        )?;
        let raw = exact(
            arcs,
            original_manifest.result.as_ref().ok_or_else(no)?,
            RESULT,
        )?;
        let orig: PrivateResult = decode(&raw, RESULT)?;
        let prep: PreparedOriginal =
            decode(&exact(arcs, &original_manifest.prepared, PACKAGE)?, PACKAGE)?;
        let (state, image) = checked_result(
            &raw,
            &original_manifest.context,
            &i,
            &prep.prepared_proto.bytes(PACKAGE)?,
            &sc.rpc,
        )?;
        if state != core::Outcome::Uncertain
            || orig.state != "image_accepted"
            || orig.provider_status != Some(0)
        {
            return Err(no());
        }
        identity_originals(&orig.private_original, &sc.rpc)?;
        let Stage::Unary(ack) = &orig.private_original.operation else {
            return Err(no());
        };
        if ack.method != "ImageGetOrCreate"
            || !ack.rpc_entered
            || ack.request.bytes(PACKAGE)? != prep.prepared_proto.bytes(PACKAGE)?
            || ack
                .response
                .as_ref()
                .ok_or_else(no)?
                .bytes(i.maximum_response_bytes as usize)?
                .is_empty()
            || encode(&orig.private_original.context)? != encode(&original_manifest.context)?
            || original_manifest.context.execution_id != exec
            || original_manifest.context.attempt_id != attempt
            || original_manifest.context.consumption_command_id != original.consumption_command_id
            || original_manifest.context.request_sha256 != original.request_sha256
            || manifest.context.execution_id != exec
            || manifest.context.attempt_id != attempt
            || manifest.context.consumption_command_id != o.consumption_command_id
            || manifest.context.request_sha256 != o.request_sha256
        {
            return Err(no());
        }
        let binding = ReadBinding {
            data: d,
            original_proto_sha256: prep.prepared_proto.sha256,
            original_result_sha256: hash(&raw),
            image_id: image.ok_or_else(no)?,
            original_context: original_manifest.context,
        };
        let prep: PreparedOriginal = decode(&exact(arcs, &manifest.prepared, PACKAGE)?, PACKAGE)?;
        let raw = exact(arcs, manifest.result.as_ref().ok_or_else(no)?, RESULT)?;
        let (outcome, image) = checked_read_result(
            &raw,
            &manifest.context,
            &prep.prepared_proto.bytes(PACKAGE)?,
            &i,
            &sc.rpc,
            &binding,
        )?;
        if outcome != core::Outcome::Completed
            || manifest.outcome != outcome
            || manifest.object_id_sha256.as_deref()
                != Some(hash(binding.image_id.as_bytes()).as_str())
        {
            return Err(no());
        }
        let terminal: PrivateResult = decode(&raw, RESULT)?;
        let Stage::Stream(stream) = terminal.private_original.operation else {
            return Err(no());
        };
        Ok(project(image.ok_or_else(no)?, stream.responses.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn olmo_import_keeps_one_funded_estimate_and_requires_restored_fresh_originals() {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let digest = "c".repeat(64);
        let mut gate = Gate {
            profile: "fixed_olmo_modal_import_eligibility_v2".into(),
            publication_attempt_id: "publish-1".into(),
            publication: PublishedRegistrySource {
                observation_id: "publication-1".into(),
                publication_receipt_sha256: digest.clone(),
                committed_sequence: 2,
                manifest_sha256: OLMO_REGISTRY_IMAGE.split_once("@sha256:").unwrap().1.into(),
                push_credential_sha256: "a".repeat(64),
                final_http_date: "Tue, 24 Nov 2026 12:00:00 GMT".into(),
            },
            joint_budget_binding_sha256: JOINT.into(),
            baseline_policy_sha256: BASELINE.into(),
            restored_original_sha256: digest.clone(),
            restored_unix_seconds: now - 2,
            issued_unix_seconds: now - 1,
            valid_until_unix_seconds: now + 360,
            holder_sha256: digest.clone(),
            registry_credential_sha256: "b".repeat(64),
            credential_enrollment_sha256: digest.clone(),
            principal_sha256: digest.clone(),
            workspace_id_sha256: WORKSPACE.into(),
            billing_attribution_sha256: digest,
            import_reserve_nano_usd: 3_000_000_000,
        };
        let allocations = [
            core::Operation::AppCreate,
            core::Operation::RegistrySecretEnroll,
            core::Operation::ImageBuildImport,
        ]
        .map(|op| stage(op).1);
        assert_eq!(
            allocations.iter().sum::<i64>(),
            gate.import_reserve_nano_usd as i64
        );
        assert!(gate.check().is_ok());
        gate.registry_credential_sha256 = gate.publication.push_credential_sha256.clone();
        assert!(gate.check().is_err());
        gate.registry_credential_sha256 = "b".repeat(64);
        gate.import_reserve_nano_usd += 1;
        assert!(gate.check().is_err());
        gate.import_reserve_nano_usd -= 1;
        gate.workspace_id_sha256 = "d".repeat(64);
        assert!(gate.check().is_err());
        gate.workspace_id_sha256 = WORKSPACE.into();
        gate.valid_until_unix_seconds = now;
        assert!(gate.check().is_err());
    }
}
