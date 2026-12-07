// Root-selected private loopback operator service. Opening selects no ticket.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CalibrationOpeningInputs {
    schema: String,
    original_startup: Pin,
    // The verified stopped tip advances after admitted work. The dispatcher
    // and its manager-owned path remain identical on a later opening.
    checkpoint_selector: PathBuf,
    episode: Pin,
    plan: Pin,
    scope: Pin,
    input_grants: Pin,
    specification: Pin,
    instrument: Pin,
    request: Pin,
    // This stable manager-owned descriptor may be published after the daemon
    // argv is pinned; its content is outside the sender's own digest cycle.
    #[serde(default)]
    operating_descriptor: Option<PathBuf>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CalibrationCheckpointSelector {
    schema: String,
    stopped_checkpoint: Pin,
}

fn selected_calibration_checkpoint(raw: &[u8]) -> Result<Pin, LabError> {
    let value = lab_core::decode_record_json(raw)?;
    if lab_core::canonical_record_bytes(&value)? != raw { return Err(invalid()); }
    let current: CalibrationCheckpointSelector = serde_json::from_value(value).map_err(|_| invalid())?;
    if current.schema != "catechism-calibration-current-checkpoint/1" ||
        !current.stopped_checkpoint.path.is_absolute() { return Err(invalid()); }
    lab_core::validate_digest(&current.stopped_checkpoint.sha256)?;
    Ok(current.stopped_checkpoint)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CalibrationOperatingDescriptor {
    schema: String,
    preparation: Pin,
    #[serde(default)]
    authority: Option<Pin>,
    #[serde(default)]
    controller: Option<Pin>,
    #[serde(default)]
    retained_preparation: Option<CalibrationRetainedPreparation>,
    #[serde(default)]
    settled_replacement: Option<CalibrationSettledPreparation>,
    #[serde(default)]
    disposition_proof_sha256: Option<String>,
    #[serde(default)]
    precreate_proof_sha256: Option<String>,
    #[serde(default)]
    retained_phase: Option<Pin>,
    #[serde(default)]
    named_terminal: Option<NamedTerminalFiles>,
    #[serde(default)]
    qwen_volume: Option<VolumeFiles>,
    #[serde(default)]
    qwen_cpu:Option<MountedCpuFiles>,
    #[serde(default)]
    retained_mounted:Option<RetainedMountedFiles>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RetainedMountedFiles { packet:Pin, public_tokenizer:Pin }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VolumeFiles { scope:Pin, decision:Pin, manager_directory:PathBuf }

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedTerminalFiles {
    selection: Pin,
    observation: Pin,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CalibrationRetainedPreparation {
    stopped: lab_store::StoreInfo,
    preparation: Pin,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CalibrationSettledPreparation {
    stopped: lab_store::StoreInfo,
    preparation: Pin,
    precreate_proof_sha256: String,
}
// Startup has no HTTP response channel. Log only the fixed stage name to the
// host journal. A nested storage error may contain a private path or value.
fn calibration_opening_stage<T>(name: &'static str, result: Result<T, LabError>) -> Result<T, LabError> {
    result.inspect_err(|_| eprintln!("labd: calibration startup failed during {name}"))
}

pub fn prepare_calibration(fields: &BTreeMap<String, String>) -> Result<(SocketAddr, axum::Router), LabError> {
    let input = Pin {
        path: fields.get("--recovery-config").ok_or_else(invalid)?.into(),
        sha256: fields.get("--recovery-config-sha256").ok_or_else(invalid)?.clone(),
    };
    let e: CalibrationOpeningInputs = episode_input(&input, 16384)?;
    if e.schema != "catechism-calibration-opening/2" || !e.checkpoint_selector.is_absolute() ||
        e.checkpoint_selector.file_name().and_then(|s| s.to_str()) != Some("calibration-current-checkpoint.json") { return Err(invalid()); }
    let old_doc = episode_input(&e.original_startup, 256 * 1024)?;
    let destination = check_destination_schema(&old_doc)?;
    let old: Selection = serde_json::from_value(old_doc).map_err(|_| invalid())?;
    let selected = selected_calibration_checkpoint(&crate::worker_tls::manager_read(&e.checkpoint_selector, 8192)?)?;
    let checkpoint: GpuDiskCheckpoint = episode_input(&selected, 1024 * 1024)?;
    let original: lab_store::post_campaign_episode::PostCampaignEpisode = episode_input(&e.episode, 16384)?;
    let mut scope = lab_store::calibration_episode::CalibrationScope::from_inputs(original,
        &e.plan.manager_read(4096)?, &e.scope.manager_read(4096)?, &e.input_grants.manager_read(4096)?,
        &e.specification.manager_read(4096)?, &e.instrument.manager_read(4096)?, &e.request.manager_read(4096)?)?;
    let mut controller: Option<lab_store::calibration_controller::Enrollment> = None;
    let mut named_terminal=None;
    let mut qwen_volume=None;
    let mut retained_mounted=None;
    let mut phase_recovery: Option<lab_store::PhaseRecovery> = None;
    if let Some(path)=e.operating_descriptor {
        if !path.is_absolute() || path.file_name().and_then(|s|s.to_str())!=Some("calibration-operating.json") { return Err(invalid()); }
        let raw=crate::worker_tls::manager_read(&path,16384)?;
        let value=lab_core::decode_record_json(&raw)?;
        if lab_core::canonical_record_bytes(&value)?!=raw { return Err(invalid()); }
        let opts:CalibrationOperatingDescriptor=serde_json::from_value(value).map_err(|_|invalid())?;
        if opts.schema!=if opts.retained_mounted.is_some() {"catechism-private-calibration-operating/7"} else if opts.qwen_cpu.is_some() {"catechism-private-calibration-operating/6"} else if opts.qwen_volume.is_some() {"catechism-private-calibration-operating/5"} else if opts.named_terminal.is_some() {"catechism-private-calibration-operating/4"} else if opts.retained_phase.is_some() {"catechism-private-calibration-operating/3"} else if opts.settled_replacement.is_some() {"catechism-private-calibration-operating/2"} else {"catechism-private-calibration-operating/1"} {return Err(invalid());}
        if opts.qwen_cpu.is_some() && opts.qwen_volume.is_none(){return Err(invalid());}
        if let Some(files)=opts.qwen_volume.as_ref(){
            if opts.named_terminal.is_some() || opts.retained_phase.is_some() || opts.authority.is_some() || opts.controller.is_some() || opts.precreate_proof_sha256.is_some()
               || !files.manager_directory.is_absolute() || files.decision.sha256!=lab_store::qwen_volume::DECISION {return Err(invalid());}
            let selected:lab_core::qwen_volume::Scope=episode_input(&files.scope,8192)?;
            files.decision.manager_read(16384)?;selected.validate()?;
            if selected.pin()?!=files.scope.sha256 || selected.decision_sha256!=files.decision.sha256{return Err(invalid());}
            let mounted_scope=opts.qwen_cpu.as_ref().map(|v|episode_input::<lab_core::qwen_mounted_cpu::channel::Scope>(&v.scope,8192)).transpose()?;
            if let Some(cpu)=mounted_scope.as_ref(){if Some(&cpu.pin()?)!=opts.qwen_cpu.as_ref().map(|v|&v.scope.sha256) || cpu.volume_scope_sha256!=selected.pin()?{return Err(invalid());}}
            qwen_volume=Some(crate::calibration_episode::volume::Selected{scope:selected,manager_directory:files.manager_directory.clone(),mounted_scope});
        }
        retained_mounted=opts.retained_mounted;
        if retained_mounted.is_some() && (opts.qwen_cpu.is_none() || opts.qwen_volume.is_none()) {return Err(invalid());}
        if let Some(files)=opts.named_terminal.as_ref() {
            if opts.retained_phase.is_some() || opts.authority.is_some() || opts.controller.is_some() || opts.precreate_proof_sha256.is_some() {return Err(invalid());}
            let selection:lab_store::MacTerminalSelection=episode_input(&files.selection,8192)?;
            if selection.observation_sha256!=files.observation.sha256 {return Err(invalid());}
            named_terminal=Some(lab_store::NamedMacTerminal::from_manager_files(selection,
                files.observation.manager_read(32*1024*1024)?)?);
        }
        if let Some(pin)=opts.retained_phase.as_ref() {
            if opts.authority.is_some() || opts.controller.is_some() || opts.precreate_proof_sha256.is_some() {return Err(invalid());}
            phase_recovery=Some(episode_input(pin,8192)?);
        }
        if let Some(retained) = opts.retained_preparation {
            scope = scope.with_retained_preparation(
                episode_input(&retained.preparation, 256 * 1024)?, retained.stopped)?;
        }
        if let Some(pin) = opts.disposition_proof_sha256 {
            scope = scope.with_disposition_proof(pin)?;
        }
        if let Some(retained)=opts.settled_replacement {
            if opts.precreate_proof_sha256.is_some() {return Err(invalid());}
            scope=scope.with_settled_replacement_prefix(episode_input(&retained.preparation,256*1024)?,
                retained.precreate_proof_sha256,retained.stopped)?;
        }
        scope=scope.with_preparation(episode_input(&opts.preparation, 256*1024)?)?;
        if let Some(pin)=opts.precreate_proof_sha256 {
            if opts.authority.is_some() || opts.controller.is_some() { return Err(invalid()); }
            scope = scope.with_precreate_proof(pin)?;
        }
        if let Some(authority)=opts.authority.as_ref() { scope=scope.with_activation_authority(episode_input(authority,256*1024)?)?; }
        controller=opts.controller.as_ref().map(|pin|episode_input(pin, 256*1024)).transpose()?;
    }
    if let Some(v)=qwen_volume.as_ref(){scope=scope.with_volume_scope(v.scope.clone())?;if let Some(cpu)=&v.mounted_scope{scope=scope.with_mounted_cpu(cpu.clone())?;}}
    if let Some(files)=&retained_mounted { scope=scope.with_mounted_evidence(
        &files.packet.manager_read(lab_store::calibration_episode::retention::MAX_PACKET)?,
        &files.public_tokenizer.manager_read(8<<20)?)?; }
    let cut = scope.completed_prefix();
    if !old.owner_listen.ip().is_loopback() || old.owner_listen.port() == 0 || !old.database.is_absolute()
        || !old.owner_token_file.is_absolute() || old.generation != cut.generation
        || checkpoint.database.tip.generation != old.generation || checkpoint.database.tip.sequence < cut.sequence {
        return Err(invalid());
    }
    let token = crate::read_token(&old.owner_token_file)?;
    if !crate::valid_private_service_token(&token) { return Err(invalid()); }
    let store = calibration_opening_stage("ledger and history verification",
        open_calibration_store(destination, &old, checkpoint, scope))?;
    let app = calibration_opening_stage("private controller enrollment", if retained_mounted.is_some(){crate::calibration_episode::retained_mounted::router(store,token)}else if let Some(v)=qwen_volume{crate::calibration_episode::volume::router(store,token,v)}else{match (named_terminal,phase_recovery,controller.as_ref()) {
        (Some(selection),None,None)=>crate::calibration_episode::router_with_named_terminal(store,token,selection),
        (Some(_),_,_)=>return Err(invalid()),
        (None,Some(recovery),None)=>crate::calibration_episode::router_with_retained_phase(store,token,recovery),
        (None,Some(_),Some(_))=>return Err(invalid()),
        (None,None,Some(enrollment))=>crate::calibration_episode::router_with_controller(store,token,enrollment),
        (None,None,None)=>crate::calibration_episode::router(store,token),
    }}.map_err(|e|e.into_parts().1))?;
    Ok((old.owner_listen, app))
}

#[cfg(test)]
mod calibration_checkpoint_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn unchanged_opening_can_select_two_verified_stopped_tips() {
        let temp = tempfile::tempdir().unwrap();
        let db = temp.path().join("store.sqlite");
        let selector_path = temp.path().join("calibration-current-checkpoint.json");
        let digest = "a".repeat(64);
        let fixed = json!({"path":"/immutable/qualified-record.json","sha256":digest});
        let opening = lab_core::canonical_record_bytes(&json!({
            "schema":"catechism-calibration-opening/2", "checkpoint_selector":selector_path,
            "original_startup":fixed, "episode":fixed, "plan":fixed, "scope":fixed,
            "input_grants":fixed, "specification":fixed, "instrument":fixed, "request":fixed
        })).unwrap();
        let opening_hash = sagrada_lab::sha256(&opening);
        let mut store = Store::create(&db,"calibration-restart-regression").unwrap();
        for (index, session) in ["first","second"].iter().enumerate() {
            let c = lab_core::Envelope {
                command_id:session.to_string(), command_type:"session.create".into(), schema_version:2,
                payload:json!({"session_id":session}), expected_head:None, preconditions:BTreeMap::new(),
            };
            store.execute(&c).unwrap();
            let tip = store.info().unwrap();
            drop(store);
            let checkpoint = lab_core::canonical_record_bytes(&serde_json::to_value(&tip).unwrap()).unwrap();
            let checkpoint_path = temp.path().join(format!("checkpoint-{index}.json"));
            std::fs::write(&checkpoint_path,&checkpoint).unwrap();
            let select = |sha: &str| lab_core::canonical_record_bytes(&json!({
                "schema":"catechism-calibration-current-checkpoint/1",
                "stopped_checkpoint":{"path":checkpoint_path,"sha256":sha}
            })).unwrap();
            let entry:CalibrationOpeningInputs=serde_json::from_slice(&opening).unwrap();
            std::fs::write(&selector_path,select(&sagrada_lab::sha256(&checkpoint))).unwrap();
            let pin=selected_calibration_checkpoint(&std::fs::read(entry.checkpoint_selector).unwrap()).unwrap();
            let frozen=std::fs::read(&pin.path).unwrap();
            assert_eq!(sagrada_lab::sha256(&frozen),pin.sha256);
            store=Store::open(&db,"calibration-restart-regression").unwrap();
            assert_eq!(serde_json::to_value(store.info().unwrap()).unwrap(),serde_json::from_slice::<serde_json::Value>(&frozen).unwrap());
            assert_eq!(sagrada_lab::sha256(&opening),opening_hash);
            assert!(selected_calibration_checkpoint(&select("invalid")).is_err());
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MountedCpuFiles{scope:Pin}
