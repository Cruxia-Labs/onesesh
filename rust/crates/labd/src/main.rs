use lab_core::LabError;
use lab_store::{canonical_storage::SealedStoragePins, Store};
use std::{collections::BTreeMap, net::SocketAddr, path::PathBuf, sync::Arc};
mod provisioning_startup;
mod database_capacity_startup;
mod provider_workspace_startup;
mod existing_host_storage_startup;
mod startup_timing;
mod provider_unsent_startup;
const VERIFY_SEALED_RESTORE: &str = "verify-sealed-restore";
const RESTORE_STORAGE_PINS: [&str; 4] = [
    "--expected-canonical-plan-sha256",
    "--expected-artifacts-journal-sha256",
    "--expected-provider-journal-sha256",
    "--expected-archive-journal-sha256",
];

fn private_disk_mode(mode: &str) -> bool {
    [
        labd::paused_clone::MODE,
        labd::olmo_cpu_clone::MODE,
        labd::olmo_cpu_clone::MOUNT_LAYOUT_MODE,
        labd::olmo_cpu_clone::MOUNT_LAYOUT_OBSERVATION_MODE,
        labd::olmo_cpu_clone::CORRECTED_STORAGE_MODE,
        labd::olmo_cpu_clone::PAIRED_VOLUME_MODE,
        labd::olmo_cpu_clone::PUBLIC_WORKSPACE_MODE,
        labd::olmo_gpu_activation_clone::MODE,
        labd::post_campaign_episode::MODE,
        labd::calibration_episode::MODE,
    ].contains(&mode)
}

fn args() -> Result<(String, BTreeMap<String, String>), LabError> {
    parse_args(std::env::args().skip(1))
}

fn parse_args(mut input: impl Iterator<Item = String>) -> Result<(String, BTreeMap<String, String>), LabError> {
    let mode = input
        .next()
        .ok_or_else(|| LabError::Invalid("expected an explicit daemon mode".into()))?;
    if private_disk_mode(&mode) {
        return labd::paused_clone::parse_args(input).map(|fields| (mode, fields));
    }
    if !labd::tiny_adjudication::is_mode(&mode) && mode != "init" && mode != "serve" && mode != VERIFY_SEALED_RESTORE && !provider_unsent_startup::is_mode(&mode) && mode != labd::archive_maintenance::MODE
        && mode != labd::archive_maintenance::IMPORT_MODE && !labd::storage_maintenance::is_mode(&mode) && mode != labd::resource_planning::MODE && mode != labd::resource_planning::POLICY_MODE && mode != labd::resource_planning::POLICY_ALLOWANCE_MODE && mode != labd::admin_registry_startup::MODE && mode != provider_workspace_startup::MODE && mode!=labd::olmo_campaign_startup::MODE && mode!=labd::olmo_campaign_startup::COLLECTION_MODE && mode!=labd::olmo_campaign_startup::OFFLINE_COLLECTION_MODE && mode!=labd::olmo_campaign_startup::PATH_MODE {
        return Err(LabError::Invalid("expected an explicit daemon mode".into()));
    }
    let mut fields = BTreeMap::new();
    while let Some(key) = input.next() {
        if ![
            labd::olmo_campaign_startup::CONFIG,labd::olmo_campaign_startup::CONFIG_SHA,labd::olmo_campaign_startup::WINDOW,
            labd::olmo_setup::ARG,
            "--db",
            "--generation",
            "--token-file",
            "--listen",
            "--tiny-config",
            labd::catechism_learn::CONFIG,
            labd::catechism_learn::CONFIG_SHA,
            labd::catechism_order_start::CONFIG, labd::catechism_order_start::CONFIG_SHA,
            "--fixed-tiny-config",
            database_capacity_startup::ARGUMENT,
            database_capacity_startup::CANONICAL_ARGUMENT,
            "--provider-config",
            labd::provider_workspace::GEOMETRY_ARGUMENT,
            labd::provider_workspace::HASH_ARGUMENT,
            provider_workspace_startup::ACTION,
            provider_workspace_startup::ROOT,
            provider_workspace_startup::ADAPTER,
            provider_workspace_startup::LAYOUT,
            provider_workspace_startup::LAYOUT_HASH,
            "--handoff-config",
            "--activation-config",
            existing_host_storage_startup::PATH,
            existing_host_storage_startup::SHA256,
            existing_host_storage_startup::CLIENT,
            existing_host_storage_startup::WORKSPACE_ROOT,
            "--exposure-config",
            "--sandbox-worker-config",
            "--worker-tls-config",
            "--sandbox-enrollment-command-file",
            "--sandbox-enrollment-command-sha256",
            "--sandbox-systemd-startup",
            "--sandbox-systemd-administrative-selector",
            "--provisioning-systemd-startup",
            "--plan-file",
            "--plan-sha256",
            "--expected-head",
            "--expected-sequence",
            "--expected-database-sha256",
            provider_unsent_startup::PROOF_FILE,
            provider_unsent_startup::CORRECTION_DIR,
        ]
        .contains(&key.as_str()) && !RESTORE_STORAGE_PINS.contains(&key.as_str())
        {
            return Err(LabError::Invalid("unsupported argument".into()));
        }
        let value = input
            .next()
            .ok_or_else(|| LabError::Invalid("missing argument value".into()))?;
        if fields.insert(key, value).is_some() {
            return Err(LabError::Invalid("duplicate argument".into()));
        }
    }
    if labd::catechism_order_start::selected(&mode, &fields)? {return Ok((mode, fields));}
    if labd::catechism_learn::selected(&mode, &fields)? { return Ok((mode, fields)); }
    if labd::olmo_setup::selected(&mode,&fields)?{return Ok((mode,fields));}
    if labd::olmo_campaign_startup::selected(&mode,&fields)?{return Ok((mode,fields));}
    let restore_pins = RESTORE_STORAGE_PINS.iter().filter(|key| fields.contains_key(**key)).count();
    if mode == VERIFY_SEALED_RESTORE {
        if ![0, RESTORE_STORAGE_PINS.len()].contains(&restore_pins)
            || fields.len() != 5 + restore_pins
            || !["--db", "--generation", "--expected-head", "--expected-sequence",
            "--expected-database-sha256"].iter().all(|key| fields.contains_key(*key)) {
            return Err(LabError::Invalid("sealed restore requires exactly the offline database and its expected identities".into()));
        }
        return Ok((mode, fields));
    }
    if fields.contains_key("--expected-database-sha256") || restore_pins != 0 {
        return Err(LabError::Invalid("database seal is only accepted by offline restore verification".into()));
    }
    provider_unsent_startup::validate(&mode, &fields)?;
    if provider_unsent_startup::is_mode(&mode) { return Ok((mode, fields)); }
    provider_workspace_startup::validate(&mode,&fields)?;
    if mode==provider_workspace_startup::MODE {return Ok((mode,fields));}
    if fields.contains_key("--fixed-tiny-config")
        && (mode != "serve" || !fields.contains_key("--activation-config")
            || ["--tiny-config", "--sandbox-worker-config", "--sandbox-systemd-startup",
                "--worker-tls-config", provisioning_startup::ARGUMENT]
                .iter().any(|key| fields.contains_key(*key)))
    {
        return Err(LabError::Invalid("fixed Tiny requires its own operational serve configuration".into()));
    }
    database_capacity_startup::selected(&mode, &fields)?;
    existing_host_storage_startup::selected(&mode, &fields)?;
    let geometry=fields.get(labd::provider_workspace::GEOMETRY_ARGUMENT);
    let geometry_hash=fields.get(labd::provider_workspace::HASH_ARGUMENT);
    if geometry.is_some()!=geometry_hash.is_some()
        || (geometry.is_some() && (mode!="serve" || !fields.contains_key("--provider-config"))) {
        return Err(LabError::Invalid("provider workspace geometry and digest require serve with provider configuration".into()));
    }
    if let Some(hash)=geometry_hash { lab_core::validate_digest(hash)?; }
    // Closed administrative selection is checked before any startup profile
    // can capture a descriptor, read private inputs or construct an adapter.
    labd::admin_registry_startup::selected(&mode, &fields)?;
    labd::archive_maintenance::validate_selection(&mode, &fields)?;
    Ok((mode, fields))
}

/// Explicit static V2 selection. It never imports a hash, path or authority
/// from argv and cannot be combined with the legacy FD3/path-based startup.
fn named_startup_selection(
    mode: &str,
    fields: &BTreeMap<String, String>,
) -> Result<Option<labd::systemd_sandbox_startup::SystemdStartupSelection>, LabError> {
    use labd::systemd_sandbox_startup::SystemdStartupSelection;
    let Some(profile) = fields.get("--sandbox-systemd-startup") else {
        if fields.contains_key("--sandbox-systemd-administrative-selector") {
            return Err(LabError::Invalid("named startup profile required".into()));
        }
        return Ok(None);
    };
    if mode != "serve" || profile != "v2"
        || ["--sandbox-worker-config", "--worker-tls-config",
            "--sandbox-enrollment-command-file", "--sandbox-enrollment-command-sha256"]
            .iter().any(|key| fields.contains_key(*key))
        || ["--db", "--generation", "--token-file"]
            .iter().any(|key| !fields.contains_key(*key))
    {
        return Err(LabError::Invalid("named startup requires explicit serve V2 without legacy inputs".into()));
    }
    match fields.get("--sandbox-systemd-administrative-selector").map(String::as_str) {
        None => Ok(Some(SystemdStartupSelection::Ordinary)),
        Some("explicit") => Ok(Some(SystemdStartupSelection::AdministrativeEnrollment)),
        _ => Err(LabError::Invalid("named administrative selection must be explicit".into())),
    }
}

include!("olmo_path_main.inc");
fn main() {
    // Activation ownership/environment is consumed before Tokio creates any
    // threads. TLS has no implicit direct-bind or nonactivated fallback.
    let result = (|| {
        #[cfg(target_os="linux")]
        if std::env::args().nth(1).as_deref()==Some("ohio-1477-archive") {
            return ohio_archive_admin::command().map_err(|e|LabError::Storage(e.to_string()))
        }
        let (mode, fields) = args()?;
        if private_disk_mode(&mode) {
            #[cfg(not(target_os = "linux"))]
            return Err(LabError::Invalid("replacement disk activation requires Linux".into()));
            #[cfg(target_os = "linux")]
            {
                labd::worker_tls::refuse_unused_activation()?;
                let (address, app) = if mode == labd::calibration_episode::MODE {
                    labd::olmo_campaign_startup::prepare_calibration(&fields)?
                } else if mode == labd::post_campaign_episode::MODE {
                    labd::olmo_campaign_startup::prepare_episode(&fields)?
                } else if mode == labd::olmo_gpu_activation_clone::MODE {
                    labd::olmo_gpu_activation_clone::prepare(&fields)?
                } else if mode == labd::olmo_cpu_clone::PUBLIC_WORKSPACE_MODE {
                    labd::olmo_cpu_clone::prepare_public_workspace(&fields)?
                } else if mode == labd::olmo_cpu_clone::PAIRED_VOLUME_MODE {
                    labd::olmo_cpu_clone::prepare_paired_volume(&fields)?
                } else if mode == labd::olmo_cpu_clone::CORRECTED_STORAGE_MODE {
                    labd::olmo_cpu_clone::prepare_corrected_storage(&fields)?
                } else if mode == labd::olmo_cpu_clone::MOUNT_LAYOUT_OBSERVATION_MODE {
                    labd::olmo_cpu_clone::prepare_mount_layout_observation(&fields)?
                } else if mode == labd::olmo_cpu_clone::MOUNT_LAYOUT_MODE {
                    labd::olmo_cpu_clone::prepare_mount_layout(&fields)?
                } else if mode == labd::olmo_cpu_clone::MODE {
                    labd::olmo_cpu_clone::prepare(&fields)?
                } else {
                    labd::paused_clone::prepare(&fields)?
                };
                let runtime = tokio::runtime::Builder::new_multi_thread().enable_all().build()
                    .map_err(|_| LabError::Storage("recovery runtime unavailable".into()))?;
                return runtime.block_on(async move {
                    let listener = tokio::net::TcpListener::bind(address).await
                        .map_err(|_| LabError::Storage("recovery listener unavailable".into()))?;
                    axum::serve(listener, app).with_graceful_shutdown(shutdown_signal()).await
                        .map_err(|_| LabError::Storage("recovery service stopped unexpectedly".into()))
                });
            }
        }
        if mode == labd::olmo_campaign_startup::COLLECTION_MODE || mode == labd::olmo_campaign_startup::OFFLINE_COLLECTION_MODE {
            #[cfg(not(target_os = "linux"))]
            return Err(LabError::Invalid("Private inspector collection requires Linux".into()));
            #[cfg(target_os = "linux")]
            {
                let receipt = labd::olmo_campaign_startup::collect_paused(&fields, mode == labd::olmo_campaign_startup::OFFLINE_COLLECTION_MODE)?;
                println!("{}", serde_json::to_string(&receipt).map_err(|_| LabError::Storage("Receipt output unavailable".into()))?);
                return Ok(());
            }
        }
        if mode==labd::olmo_campaign_startup::PATH_MODE{
            #[cfg(not(target_os="linux"))]return Err(LabError::Invalid("OLMo path requires Linux".into()));
            #[cfg(target_os="linux")]{
                let start=labd::olmo_campaign_startup::path_private(&fields)?;
                let rt=tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|_|LabError::Storage("OLMo runtime unavailable".into()))?;
                let result=rt.block_on(run_closed_path(start));rt.shutdown_timeout(std::time::Duration::from_secs(5)); return result;
            }
        }
        if mode==labd::olmo_campaign_startup::MODE{
            #[cfg(not(target_os="linux"))]
            return Err(LabError::Invalid("Supervised OLMo startup requires Linux and the named service-manager inputs".into()));
            #[cfg(target_os="linux")]
            {
                // main has not created any threads; this mode exclusively owns the inherited descriptor range.
                let selected=unsafe{labd::olmo_campaign_startup::capture(&fields)}?;
                let runtime=tokio::runtime::Builder::new_multi_thread().enable_all().build().map_err(|_|LabError::Storage("OLMo runtime unavailable".into()))?;
                let answer=runtime.block_on(async move{
                    let listener=tokio::net::TcpListener::bind(selected.owner_listen).await.map_err(|_|LabError::Storage("OLMo owner listener unavailable".into()))?;
                    let (stop,stopped)=tokio::sync::watch::channel(false);
                    let signals=stop.clone();tokio::spawn(async move{shutdown_signal().await;let _=signals.send(true);});
                    serve_pair(listener,selected.pair,Some(selected.tls),stop,stopped).await
                });runtime.shutdown_timeout(std::time::Duration::from_secs(5));return answer;
            }
        }
        if mode == VERIFY_SEALED_RESTORE {
            let sequence = fields["--expected-sequence"].parse()
                .map_err(|_| LabError::Invalid("sealed restore sequence invalid".into()))?;
            let pins = fields.get(RESTORE_STORAGE_PINS[0]).map(|plan| SealedStoragePins {
                canonical_plan_sha256: plan.clone(),
                artifacts_journal_sha256: fields[RESTORE_STORAGE_PINS[1]].clone(),
                provider_journal_sha256: fields[RESTORE_STORAGE_PINS[2]].clone(),
                archive_journal_sha256: fields[RESTORE_STORAGE_PINS[3]].clone(),
            });
            let info = Store::verify_sealed_restore_with_storage(
                std::path::Path::new(&fields["--db"]), &fields["--generation"], sequence,
                &fields["--expected-head"], &fields["--expected-database-sha256"], pins.as_ref(),
            )?;
            println!("{}", serde_json::to_string(&info).map_err(|_| LabError::Storage("restore output unavailable".into()))?);
            return Ok(());
        }
        if provider_unsent_startup::is_mode(&mode) {
            println!("{}", provider_unsent_startup::run(&mode, &fields)?);
            return Ok(());
        }
        if mode==provider_workspace_startup::MODE {
            println!("{}",provider_workspace_startup::run(&fields)?);
            return Ok(());
        }
        if mode == labd::admin_registry_startup::MODE {
            let loaded = labd::admin_registry_startup::inspect_selected(&fields)?;
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all().build()
                .map_err(|_| LabError::Storage("runtime unavailable".into()))?;
            let result = runtime.block_on(run_administrative_registry(loaded));
            runtime.shutdown_timeout(std::time::Duration::from_secs(5));
            return result;
        }
        if labd::tiny_adjudication::is_mode(&mode) {
            println!("{}", labd::tiny_adjudication::run(&mode, &fields)?);
            return Ok(());
        }
        if mode == labd::resource_planning::POLICY_ALLOWANCE_MODE {
            println!("{}", labd::resource_planning::run_policy_allowance(&fields)?);
            return Ok(());
        }
        if mode == labd::resource_planning::POLICY_MODE {
            println!("{}",labd::resource_planning::run_policy(&fields)?);
            return Ok(());
        }
        if mode == labd::resource_planning::MODE {
            println!("{}",labd::resource_planning::run(&fields)?);
            return Ok(());
        }
        if labd::storage_maintenance::is_mode(&mode) {
            println!("{}",labd::storage_maintenance::run(&mode,&fields)?);
            return Ok(());
        }
        if mode == labd::archive_maintenance::IMPORT_MODE {
            println!("{}",labd::mixed_source_import::run(&fields)?);
            return Ok(());
        }
        if mode == labd::archive_maintenance::MODE {
            let status = labd::archive_maintenance::run(&fields)?;
            println!("{status}");
            return Ok(());
        }
        let provisioning_selected = provisioning_startup::selected(&mode, &fields)?;
        let selection = named_startup_selection(&mode, &fields)?;
        // This profile owns exactly one distinct ECR input. It never invokes
        // the old eight/nine-role capture or substitutes a missing descriptor.
        let provisioning = if provisioning_selected {
            Some(unsafe { provisioning_startup::capture() }?)
        } else { None };
        // No Store/token/config open or Tokio thread precedes the sole named
        // capture. A malformed/missing inherited slot cannot alias a later FD.
        let named = selection.map(|selection| unsafe {
            labd::systemd_sandbox_startup::capture(selection)
        }).transpose().map_err(|failure| LabError::Invalid(format!(
            "named startup capture refused ({})", failure.diagnostic_code()
        )))?;
        let enrollment_command = if named.is_none() {
            explicit_enrollment_command(&mode, &fields)?
        } else { None };
        let tls = if named.is_some() || provisioning.is_some() {
            None
        } else if let Some(path) = fields.get("--worker-tls-config") {
            if mode != "serve" || !fields.contains_key("--sandbox-worker-config") {
                return Err(LabError::Invalid(
                    "worker TLS requires serve and Sandbox configuration".into(),
                ));
            }
            Some(labd::worker_tls::PreparedWorkerTls::prepare(
                std::path::Path::new(path),
            )?)
        } else {
            labd::worker_tls::refuse_unused_activation()?;
            if fields.contains_key("--sandbox-worker-config") {
                return Err(LabError::Invalid(
                    "Sandbox ingress requires activated worker TLS".into(),
                ));
            }
            None
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| LabError::Storage("runtime unavailable".into()))?;
        let result = runtime.block_on(run(mode, fields, tls, enrollment_command, named, provisioning));
        runtime.shutdown_timeout(std::time::Duration::from_secs(5));
        result
    })();
    if let Err(error) = result {
        // LabError storage detail never reaches the HTTP service; startup errors
        // are deliberately bounded too. No credential contents are displayed.
        match error {
            LabError::Invalid(s) | LabError::Conflict(s) | LabError::NotFound(s) => {
                eprintln!("labd: {s}")
            }
            LabError::Storage(_) => eprintln!("labd: storage unavailable"),
        }
        std::process::exit(1);
    }
}

/// The explicit administrative branch never enters `run` or its adapter/FD
/// profiles. Source inspection has completed before this selected token read;
/// the source-owned open keeps the same existing canonical writer lock.
async fn run_administrative_registry(
    loaded: lab_store::admin_registry_source::LoadedAdministrativeSource,
) -> Result<(), LabError> {
    let selected = loaded.selection().clone();
    let token = labd::read_token(&selected.token_file)?;
    let store = Store::open_administrative_registry(loaded)?;
    let app = labd::administrative_registry_router(store, token)?;
    let listener = tokio::net::TcpListener::bind(selected.listen).await
        .map_err(|_| LabError::Storage("administrative listener unavailable".into()))?;
    let (stop, mut stopped) = tokio::sync::watch::channel(false);
    let mut server = tokio::spawn(async move {
        axum::serve(listener, app).with_graceful_shutdown(async move {
            wait_for_stop(&mut stopped).await;
        }).await.map_err(|_| LabError::Storage("administrative service unavailable".into()))
    });
    tokio::select! {
        result = &mut server => {
            return match result {
                Ok(Err(error)) => Err(error),
                _ => Err(LabError::Storage("administrative listener stopped unexpectedly".into())),
            };
        }
        _ = shutdown_signal() => { let _ = stop.send(true); }
    }
    match tokio::time::timeout(std::time::Duration::from_secs(6), &mut server).await {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(LabError::Storage("administrative listener task unavailable".into())),
        Err(_) => {
            server.abort();
            let _ = server.await;
            Err(LabError::Storage("administrative listener drain incomplete".into()))
        }
    }
}

fn explicit_enrollment_command(
    mode: &str,
    fields: &BTreeMap<String, String>,
) -> Result<Option<lab_core::Envelope>, LabError> {
    match (
        fields.get("--sandbox-enrollment-command-file"),
        fields.get("--sandbox-enrollment-command-sha256"),
    ) {
        (None, None) => Ok(None),
        (Some(path), Some(digest)) if mode == "serve"
            && fields.contains_key("--sandbox-worker-config")
            && fields.contains_key("--worker-tls-config") => {
            labd::sandbox_install::read_enrollment_command(
                std::path::Path::new(path), digest,
            ).map(Some)
        }
        _ => Err(LabError::Invalid(
            "explicit Sandbox enrollment requires serve, both command pins and worker TLS configuration".into(),
        )),
    }
}

/// Only closed metadata leaves this function on stderr. Bodies remain in the
/// existing private archive; an uncertain write is never described as retained.
fn retain_startup_data(
    store: &mut Store,
    sink: &lab_store::startup_retention::StartupFailureRetention,
    stage: &str,
    originals: Vec<(String, Vec<u8>)>,
) -> Result<(), LabError> {
    let expected: Vec<_> = originals.iter().map(|(name, bytes)| serde_json::json!({
        "name":name, "sha256":sagrada_lab::sha256(bytes), "size_bytes":bytes.len()
    })).collect();
    let parts = originals.iter().map(|(name, bytes)|
        lab_store::startup_retention::StartupFailurePart::new(name, bytes)
    ).collect::<Result<Vec<_>,_>>()?;
    match store.retain_startup_failure(sink, stage, &parts) {
        Ok(_) => Ok(()),
        Err(error) => {
            use lab_store::startup_retention::PublicationState;
            let publications: Vec<_> = error.publication_metadata().iter().map(|item| {
                let state = match item.state {
                    PublicationState::NotAttempted => "not_attempted",
                    PublicationState::Published => "published",
                    PublicationState::PublicationUncertain => "publication_uncertain",
                    PublicationState::VerificationFailed => "verification_failed",
                };
                serde_json::json!({"name":item.name,"sha256":item.sha256,
                    "size_bytes":item.size_bytes,"state":state})
            }).collect();
            eprintln!("labd: {}", serde_json::json!({
                "profile":"startup_retention_incomplete_v1", "stage":stage,
                "diagnostic_code":error.diagnostic_code(),
                "canonical_commit_uncertain":error.canonical_commit_uncertain(),
                "expected_objects":expected,
                "publications":publications,
                "fully_retained":false,
                "automatic_retry":false
            }));
            Err(LabError::Storage("private startup retention incomplete".into()))
        }
    }
}

fn retain_preparation_failure(
    store: &mut Store,
    sink: &lab_store::startup_retention::StartupFailureRetention,
    failure: labd::systemd_sandbox_startup::SystemdStartupFailure,
) -> LabError {
    let stage = failure.diagnostic_code();
    let retained = match failure.private_parts() {
        Ok(parts) => retain_startup_data(store, sink, stage, parts.iter()
            .map(|part|(part.name().to_owned(),part.bytes().to_vec())).collect()),
        Err(_) => Err(LabError::Storage("private startup originals unavailable".into())),
    };
    // Attempt private retention before explicit cleanup of the exact child;
    // failed storage remains incomplete, never a claim of durable custody.
    // This cannot stop/rebind the separately managed SDK service.
    let cleanup = match failure.cleanup_pending_manager() {
        Ok(lab_store::systemd_identity::CleanupStatus::NothingPending) => "nothing_pending",
        Ok(lab_store::systemd_identity::CleanupStatus::Reaped) => "reaped",
        Ok(lab_store::systemd_identity::CleanupStatus::StillPending) => "still_pending",
        Err(_) => "unavailable",
    };
    eprintln!("labd: {}",serde_json::json!({"profile":"named_startup_refused_v1",
        "stage":stage,"private_retention_complete":retained.is_ok(),"manager_cleanup":cleanup,
        "service_stopped_by_cleanup":false,"automatic_retry":false}));
    match retained {
        Err(error) => error,
        Ok(()) => LabError::Invalid(format!("named startup refused ({stage})")),
    }
}

fn retain_runtime_failure(
    store: &mut Store,
    sink: &lab_store::startup_retention::StartupFailureRetention,
    stage: &str,
    runtime: &lab_store::sandbox::FixedSandboxRuntime,
) -> Result<(), LabError> {
    let parts = runtime.private_startup_parts()?;
    retain_startup_data(store,sink,stage,parts.iter()
        .map(|part|(part.name().to_owned(),part.bytes().to_vec())).collect())
}

fn retain_provisioning_failure(
    store: &mut Store,
    sink: &lab_store::startup_retention::StartupFailureRetention,
    failure: provisioning_startup::StartupFailure,
) -> LabError {
    let stage = failure.diagnostic_code();
    let retained = failure.private_parts().and_then(|parts| retain_startup_data(store, sink, stage, parts));
    let cleanup = match failure.cleanup_pending_manager() {
        Ok(lab_store::systemd_identity::CleanupStatus::NothingPending) => "nothing_pending",
        Ok(lab_store::systemd_identity::CleanupStatus::Reaped) => "reaped",
        Ok(lab_store::systemd_identity::CleanupStatus::StillPending) => "still_pending",
        Err(_) => "unavailable",
    };
    eprintln!("labd: {}", serde_json::json!({"profile":"provisioning_startup_refused_v1", "stage":stage,
        "available_private_parts_retained":retained.is_ok(), "manager_cleanup":cleanup,
        "service_stopped_by_cleanup":false,"automatic_retry":false,"credential_body_exported":false}));
    match retained { Err(error) => error, Ok(()) => LabError::Invalid(format!("provisioning startup refused ({stage})")) }
}

async fn wait_for_stop(receiver: &mut tokio::sync::watch::Receiver<bool>) {
    while !*receiver.borrow() {
        if receiver.changed().await.is_err() { break; }
    }
}

async fn wait_for_listener_exit(
    tasks: &mut tokio::task::JoinSet<Result<(), LabError>>,
    stop: &mut tokio::sync::watch::Receiver<bool>,
) -> Option<LabError> {
    tokio::select! {
        biased;
        // A listener and the supervisor may observe the same stop concurrently.
        // Preserve a ready listener error, even when a stop is also pending.
        outcome = tasks.join_next() => match outcome {
            Some(Ok(Ok(()))) if *stop.borrow() => None,
            Some(Ok(Ok(()))) => Some(LabError::Storage("listener stopped unexpectedly".into())),
            Some(Ok(Err(error))) => Some(error),
            _ => Some(LabError::Storage("listener task unavailable".into())),
        },
        _ = wait_for_stop(stop) => None,
    }
}

async fn run(
    mode: String,
    fields: BTreeMap<String, String>,
    mut tls: Option<labd::worker_tls::PreparedWorkerTls>,
    enrollment_command: Option<lab_core::Envelope>,
    named: Option<labd::systemd_sandbox_startup::CapturedSystemdSandbox>,
    provisioning: Option<provisioning_startup::CapturedStartup>,
) -> Result<(), LabError> {
    let path = PathBuf::from(
        fields
            .get("--db")
            .ok_or_else(|| LabError::Invalid("--db required".into()))?,
    );
    let generation = fields
        .get("--generation")
        .ok_or_else(|| LabError::Invalid("--generation required".into()))?;
    if mode == "init" {
        if fields.contains_key("--token-file")
            || fields.contains_key("--listen")
            || fields.contains_key("--tiny-config")
            || fields.contains_key("--provider-config")
            || fields.contains_key(labd::provider_workspace::GEOMETRY_ARGUMENT)
            || fields.contains_key(labd::provider_workspace::HASH_ARGUMENT)
            || fields.contains_key("--handoff-config")
            || fields.contains_key("--activation-config")
            || fields.contains_key("--exposure-config")
            || fields.contains_key("--sandbox-worker-config")
            || fields.contains_key("--worker-tls-config")
            || fields.contains_key("--sandbox-enrollment-command-file")
            || fields.contains_key("--sandbox-enrollment-command-sha256")
            || fields.contains_key("--sandbox-systemd-startup")
            || fields.contains_key("--sandbox-systemd-administrative-selector")
            || fields.contains_key(provisioning_startup::ARGUMENT)
        {
            return Err(LabError::Invalid(
                "init does not accept service options".into(),
            ));
        }
        let store = Store::create(&path, generation)?;
        println!(
            "{}",
            serde_json::to_string(&store.info()?)
                .map_err(|_| LabError::Storage("info encoding".into()))?
        );
        return Ok(());
    }
    // Freeze the provider's declared transport before adapter construction. A
    // live provider-only service needs the same required guard as fixed Tiny;
    // fixture transports retain their existing optional development behavior.
    let required_database_profile = database_capacity_startup::selected(&mode, &fields)?;
    let workspace_geometry=fields.get(labd::provider_workspace::GEOMETRY_ARGUMENT);
    let workspace_hash=fields.get(labd::provider_workspace::HASH_ARGUMENT);
    if workspace_geometry.is_some()!=workspace_hash.is_some()
        || (workspace_geometry.is_some() && (mode!="serve" || !fields.contains_key("--provider-config"))) {
        return Err(LabError::Invalid("provider workspace geometry and digest require serve with provider configuration".into()));
    }
    if let Some(hash)=workspace_hash { lab_core::validate_digest(hash)?; }
    let mut startup_timing=startup_timing::Timing::new();
    startup_timing.phase(startup_timing::Phase::ProviderSelection);
    let provider_selection = fields.get("--provider-config")
        .map(|path| database_capacity_startup::inspect_provider(std::path::Path::new(path)))
        .transpose()?;
    startup_timing.phase(startup_timing::Phase::StoreOpen);
    let mut store = Store::open(&path, generation)?;
    startup_timing.phase(startup_timing::Phase::DatabaseCapacity);
    database_capacity_startup::check(&store, required_database_profile.as_deref(),
        fields.get(database_capacity_startup::CANONICAL_ARGUMENT).map(String::as_str), provider_selection.as_ref())?;
    startup_timing.phase(startup_timing::Phase::Authentication);
    let token_path = fields
        .get("--token-file")
        .ok_or_else(|| LabError::Invalid("--token-file required".into()))?;
    let token = labd::read_token(std::path::Path::new(token_path))?;
    let address: SocketAddr = fields
        .get("--listen")
        .map(String::as_str)
        .unwrap_or("127.0.0.1:8765")
        .parse()
        .map_err(|_| {
            LabError::Invalid("listen must be a literal loopback socket address".into())
        })?;
    if !address.ip().is_loopback() {
        return Err(LabError::Invalid(
            "only loopback service is qualified for development".into(),
        ));
    }
    startup_timing.phase(startup_timing::Phase::TinyAdapter);
    let fixed_tiny = fields.get("--fixed-tiny-config")
        .map(|path| labd::tiny_adapter::TinyAdapter::load_fixed_host(std::path::Path::new(path)))
        .transpose()?;
    let tiny = fields
        .get("--tiny-config")
        .map(|path| labd::tiny_adapter::TinyAdapter::load(std::path::Path::new(path)))
        .transpose()?.or(fixed_tiny);
    startup_timing.phase(startup_timing::Phase::ProviderAdapter);
    let provider = fields
        .get("--provider-config")
        .map(|path| labd::provider_adapter::ProviderAdapter::load(std::path::Path::new(path)))
        .transpose()?;
    startup_timing.phase(startup_timing::Phase::Verifier);
    let activation = fields
        .get("--activation-config")
        .map(|path| {
            lab_store::activation::FixedOperationalVerifier::load(std::path::Path::new(path))
        })
        .transpose()?;
    startup_timing.phase(startup_timing::Phase::WorkspaceCapacity);
    let provider=provider.map(|adapter| match (workspace_geometry,workspace_hash) {
        (Some(path),Some(hash))=>match activation.as_ref(){
            Some(verifier)=>adapter.with_workspace_capacity_and_verifier(std::path::Path::new(path),hash,generation,verifier),
            None=>adapter.with_workspace_capacity(std::path::Path::new(path),hash,generation),
        },
        (None,None) if !adapter.requires_workspace_capacity()=>Ok(adapter),
        _=>Err(LabError::Invalid("live provider requires installed finite workspace capacity".into())),
    }).transpose()?;
    if let (Some(selected), Some(adapter)) = (&provider_selection, &provider) {
        selected.check_loaded(adapter.config_sha256())?;
    }
    startup_timing.phase(startup_timing::Phase::HandoffAdapter);
    let handoff = fields
        .get("--handoff-config")
        .map(|path| labd::handoff_adapter::HandoffAdapter::load(std::path::Path::new(path)))
        .transpose()?;
    startup_timing.phase(startup_timing::Phase::StorageInspector);
    let (activation, existing_host_inspector) = match existing_host_storage_startup::selected(&mode, &fields)? {
        None => (activation, None),
        Some(selection) => {
            let selected = lab_store::existing_host::ExistingHostStorageInspectorV3::load(
                std::path::Path::new(selection.path), selection.digest, std::path::Path::new(selection.client),
            )?;
            let selected = match (selection.workspace_root,provider.as_ref().and_then(|adapter| adapter.workspace_capacity())) {
                (Some(root),None) => match activation.as_ref() {
                    Some(verifier)=>selected.with_provider_workspace_root_and_verifier(std::path::Path::new(root),verifier)?,
                    None=>selected.with_provider_workspace_root(std::path::Path::new(root))?,
                },
                (None,Some(capacity)) => selected.with_provider_workspace_capacity(capacity)?,
                (None,None) => selected,
                (Some(_),Some(_)) => return Err(LabError::Invalid("inspection workspace guard has two selections".into())),
            };
            let selected = Arc::new(selected);
            let activation = activation.map(|verifier| {
                verifier.with_existing_host_inspector_v3(selected.clone())
            }).transpose()?;
            (activation, Some(selected))
        }
    };
    startup_timing.phase(startup_timing::Phase::ExposureVerifier);
    let exposure = fields
        .get("--exposure-config")
        .map(|path| lab_store::exposure::FixedExposureVerifier::load(std::path::Path::new(path)))
        .transpose()?;
    // Reserve the private owner listener before SDK acquisition. It is not
    // served until authentication and both router roles have been constructed.
    startup_timing.phase(startup_timing::Phase::Listener);
    let listener = tokio::net::TcpListener::bind(address)
        .await
        .map_err(|_| LabError::Storage("listen unavailable".into()))?;
    startup_timing.finish();
    let listening_address = listener.local_addr().map_err(|_| LabError::Storage("listen unavailable".into()))?;
    // One persistent signal watcher covers SDK acquisition and subsequent
    // serving. A signal during startup cannot disappear between receivers.
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let signal_stop = stop.clone();
    let _signal_task = tokio::spawn(async move {
        shutdown_signal().await;
        let _ = signal_stop.send(true);
    });
    let mut provisioning_failure_context = None;
    let provisioning_driver = if let Some(captured) = provisioning {
        // Validate the sole Store and its existing protected private sink before
        // any source/manager acquisition. No Store reference enters this wait.
        let sink = store.prepare_startup_failure_retention()?;
        let cancellation = Arc::new(lab_store::systemd_identity::Cancellation::new());
        let acquire_cancel = cancellation.clone();
        let mut acquisition = tokio::task::spawn_blocking(move || captured.prepare(&acquire_cancel));
        let mut startup_stop = stopped.clone();
        let acquired = tokio::select! {
            biased;
            _ = wait_for_stop(&mut startup_stop) => { cancellation.cancel(); acquisition.await },
            outcome = &mut acquisition => outcome,
        };
        let prepared = match acquired {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(failure)) => return Err(retain_provisioning_failure(&mut store, &sink, failure)),
            Err(_) => {
                let witness = lab_core::canonical_record_bytes(&serde_json::json!({"schema_version":1,
                    "profile":"provisioning_startup_acquisition_unknown_v1", "source_originals_complete":false,
                    "automatic_retry":false,"provider_effect_at_startup":false}))?;
                retain_startup_data(&mut store,&sink,"main_adapter",vec![("startup-failure".into(),witness)])?;
                return Err(LabError::Storage("provisioning startup acquisition outcome unknown".into()));
            }
        };
        if *stopped.borrow() || cancellation.is_cancelled() {
            return Err(retain_provisioning_failure(&mut store,&sink,prepared.failure(provisioning_startup::Stage::Cancelled)));
        }
        let Some(operational) = activation.as_ref() else {
            return Err(retain_provisioning_failure(&mut store,&sink,prepared.failure(provisioning_startup::Stage::Adapter)));
        };
        let driver = match labd::provisioning_owner::ProvisioningOwnerDriver::new(
            prepared.sender(), Arc::new(operational.clone()), Some(prepared.registry_credential()),
        ) {
            Ok(driver) => driver,
            Err(_) => return Err(retain_provisioning_failure(&mut store,&sink,prepared.failure(provisioning_startup::Stage::Adapter))),
        };
        if *stopped.borrow() {
            return Err(retain_provisioning_failure(&mut store,&sink,prepared.failure(provisioning_startup::Stage::Cancelled)));
        }
        provisioning_failure_context = Some((prepared,sink));
        Some(driver)
    } else { None };
    let enable_sandbox_owner = named.is_some() || fields.contains_key("--sandbox-worker-config");
    let mut named_failure_context = None;
    let remote_worker = if let Some(named) = named {
        // Storage/headroom is qualified BEFORE any manager/account acquisition.
        // The owned sink has no Store borrow; SDK waiting holds no transaction.
        let sink = store.prepare_startup_failure_retention()?;
        let cancellation = Arc::new(lab_store::systemd_identity::Cancellation::new());
        let acquired_cancel = cancellation.clone();
        let mut acquisition = tokio::task::spawn_blocking(move || named.prepare(&acquired_cancel));
        let mut startup_stop = stopped.clone();
        let acquired = tokio::select! {
            biased;
            _ = wait_for_stop(&mut startup_stop) => {
                cancellation.cancel();
                acquisition.await
            },
            outcome = &mut acquisition => outcome,
        };
        let prepared = match acquired {
            Ok(Ok(prepared)) => prepared,
            Ok(Err(failure)) => return Err(retain_preparation_failure(&mut store, &sink, failure)),
            Err(_) => {
                retain_startup_data(&mut store, &sink, "main_adapter", vec![])?;
                return Err(LabError::Storage("named startup acquisition outcome unknown".into()));
            }
        };
        let (runtime, prepared_tls, command) = match prepared.into_parts() {
            Ok(parts) => parts,
            Err(failure) => return Err(retain_preparation_failure(&mut store, &sink, failure)),
        };
        let runtime = Arc::new(runtime);
        if *stopped.borrow() || cancellation.is_cancelled() {
            retain_runtime_failure(&mut store, &sink, "main_cancelled", &runtime)?;
            return Err(LabError::Invalid("named startup cancelled".into()));
        }
        if let Some(command) = command {
            if store.enroll_sandbox(&command, &runtime).is_err() {
                retain_runtime_failure(&mut store, &sink, "main_enrollment", &runtime)?;
                return Err(LabError::Invalid("named startup enrollment refused".into()));
            }
        }
        let verifier = match lab_store::worker_gate::FixedWorkerVerifier::from_enrolled_sandbox(runtime.clone(), &store) {
            Ok(verifier) => verifier,
            Err(_) => {
                retain_runtime_failure(&mut store, &sink, "main_enrollment", &runtime)?;
                return Err(LabError::Invalid("named startup enrollment unavailable".into()));
            }
        };
        let ingress = match prepared_tls.qualify(verifier) {
            Ok(ingress) => ingress,
            Err(_) => {
                retain_runtime_failure(&mut store, &sink, "main_ingress", &runtime)?;
                return Err(LabError::Invalid("named startup TLS qualification refused".into()));
            }
        };
        if *stopped.borrow() {
            retain_runtime_failure(&mut store, &sink, "main_cancelled", &runtime)?;
            return Err(LabError::Invalid("named startup cancelled".into()));
        }
        named_failure_context = Some((runtime, sink));
        tls = Some(prepared_tls);
        ingress
    } else { fields
        .get("--sandbox-worker-config")
        .map(|path| {
            let verifier = if let Some(command) = &enrollment_command {
                // An explicit pinned administrative command, never automatic
                // startup repair. Inspect once without a Store borrow/SQLite
                // transaction, enroll through the sole writer, then share that
                // same sealed runtime. A later refusal preserves the receipt.
                let runtime = Arc::new(lab_store::sandbox::FixedSandboxRuntime::inspect(
                    std::path::Path::new(path),
                )?);
                store.enroll_sandbox(command, &runtime)?;
                lab_store::worker_gate::FixedWorkerVerifier::from_enrolled_sandbox(runtime, &store)?
            } else {
                lab_store::worker_gate::FixedWorkerVerifier::load_sandbox(
                    std::path::Path::new(path),
                    &store,
                )?
            };
            tls.as_ref()
                .ok_or_else(|| LabError::Invalid("worker TLS missing".into()))?
                .qualify(verifier)
        })
        .transpose()?
        .unwrap_or_else(labd::remote_worker::RemoteWorkerIngress::unavailable) };
    let build_routers = if enable_sandbox_owner {
        labd::router_pair_with_sandbox_owner_adapter
    } else {
        labd::router_pair_with_remote_worker_adapter
    };
    let pair = if let Some(path) = fields.get(labd::catechism_order_start::CONFIG) {
        labd::catechism_order_start::router_pair(store,token,std::path::Path::new(path),&fields[labd::catechism_order_start::CONFIG_SHA],activation,exposure)?
    } else if let Some(path) = fields.get(labd::catechism_learn::CONFIG) {
        labd::catechism_learn::router_pair(store, token, std::path::Path::new(path),
            &fields[labd::catechism_learn::CONFIG_SHA])?
    } else if fields.contains_key(labd::olmo_setup::ARG) {
        labd::olmo_setup::router_pair(store,token)?
    } else if let Some(driver) = provisioning_driver {
        let (prepared,sink) = provisioning_failure_context.as_ref().ok_or_else(|| LabError::Storage("provisioning startup context unavailable".into()))?;
        match labd::router_pair_with_provisioning_owner_adapter_preserving_store(
            store,token,tiny,provider,handoff,activation,exposure,remote_worker,driver,
        ) {
            Ok(pair) => pair,
            Err(failure) => {
                let (mut owned_store,error) = failure.into_parts();
                let retained_error = retain_provisioning_failure(&mut owned_store,sink,prepared.failure(provisioning_startup::Stage::Router));
                return Err(if matches!(&retained_error,LabError::Storage(_)) {retained_error} else {error});
            }
        }
    } else if let Some((runtime, sink)) = &named_failure_context {
        match labd::router_pair_with_sandbox_owner_adapter_preserving_store(
            store, token, tiny, provider, handoff, activation, exposure, remote_worker,
        ) {
            Ok(pair) => pair,
            Err(failure) => {
                let (mut owned_store, error) = failure.into_parts();
                retain_runtime_failure(&mut owned_store, sink, "main_router", runtime)?;
                return Err(error);
            }
        }
    } else if let Some(inspector) = existing_host_inspector {
        labd::router_pair_with_existing_host_inspector(
            store, token, tiny, provider, handoff, activation, exposure, remote_worker, inspector,
        )?
    } else {
        build_routers(store, token, tiny, provider, handoff, activation, exposure, remote_worker)?
    };
    eprintln!(
        "labd: development service listening on {}",
        listening_address
    );
    serve_pair(listener,pair,tls,stop,stopped).await
}
async fn serve_pair(listener:tokio::net::TcpListener,pair:labd::ServiceRouters,tls:Option<labd::worker_tls::PreparedWorkerTls>,
    stop:tokio::sync::watch::Sender<bool>,stopped:tokio::sync::watch::Receiver<bool>)->Result<(),LabError>{
    let owner_stop = stopped.clone();
    let mut tasks = tokio::task::JoinSet::new();
    if let Some(tls) = tls {
        let owner = pair.owner;
        let mut owner_stop = owner_stop;
        tasks.spawn(async move {
            axum::serve(listener, owner)
                .with_graceful_shutdown(async move {
                    while !*owner_stop.borrow() {
                        if owner_stop.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
                .map_err(|_| LabError::Storage("private service unavailable".into()))
        });
        tasks.spawn(tls.serve(pair.worker, stopped.clone()));
    } else {
        let app = pair.into_private_router();
        let mut owner_stop = owner_stop;
        tasks.spawn(async move {
            axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*owner_stop.borrow() {
                        if owner_stop.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await
                .map_err(|_| LabError::Storage("private service unavailable".into()))
        });
    }
    let mut service_stop = stopped.clone();
    let first_failure = wait_for_listener_exit(&mut tasks, &mut service_stop).await;
    let _ = stop.send(true);
    let drained = tokio::time::timeout(std::time::Duration::from_secs(6), async {
        while tasks.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    }
    if let Some(error) = first_failure {
        Err(error)
    } else {
        Ok(())
    }
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        if let Ok(mut term) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = term.recv() => {} }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod enrollment_startup_tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn sealed_storage_pins_are_all_or_none_and_offline_only() {
        let mut args = [
            VERIFY_SEALED_RESTORE, "--db", "/copied/store.db", "--generation", "g",
            "--expected-head", "head", "--expected-sequence", "64",
            "--expected-database-sha256", "db-seal",
        ].into_iter().map(str::to_owned).collect::<Vec<_>>();
        assert!(parse_args(args.clone().into_iter()).is_ok());
        for (index, pin) in RESTORE_STORAGE_PINS.into_iter().enumerate() {
            args.extend([pin.into(), "digest".into()]);
            assert_eq!(parse_args(args.clone().into_iter()).is_ok(), index == 3);
        }
        let mut mixed = args;
        mixed.extend(["--listen".into(), "127.0.0.1:8000".into()]);
        assert!(parse_args(mixed.into_iter()).is_err());
        assert!(parse_args(["serve", RESTORE_STORAGE_PINS[0], "digest"]
            .into_iter().map(str::to_owned)).is_err());
    }

    #[test]
    fn supervised_collection_and_preview_require_only_the_six_offline_fields() {
        for mode in ["inspect-supervised-tiny-no-start-v1","collect-supervised-tiny-no-start-v1"] {
            let args = vec![mode.to_owned(),"--db".into(),"/lab/db".into(),"--generation".into(),"g".into(),
                "--plan-file".into(),"/lab/private/decision".into(),"--plan-sha256".into(),"a".repeat(64),
                "--expected-head".into(),"b".repeat(64),"--expected-sequence".into(),"4".into()];
            assert!(parse_args(args.clone().into_iter()).is_ok());
            let mut mixed = args.clone();
            mixed.extend(["--listen".into(),"127.0.0.1:8000".into()]);
            assert!(parse_args(mixed.into_iter()).is_err());
            assert!(parse_args(args[..args.len()-2].iter().cloned()).is_err());
        }
    }

    #[test]
    fn storage_inspection_selection_needs_no_operational_activation_but_keeps_tiny_gate() {
        let fields = vec!["serve".to_owned(),
            existing_host_storage_startup::PATH.into(), "/must-not-open/storage.json".into(),
            existing_host_storage_startup::SHA256.into(), "a".repeat(64),
            existing_host_storage_startup::CLIENT.into(), "/must-not-open/client.json".into(),
            database_capacity_startup::ARGUMENT.into(), "b".repeat(64),
            database_capacity_startup::CANONICAL_ARGUMENT.into(), "c".repeat(64)];
        assert!(parse_args(fields.clone().into_iter()).is_ok());
        let mut fixed = fields.clone();
        fixed.extend(["--fixed-tiny-config".into(), "/must-not-open/tiny.json".into()]);
        assert!(parse_args(fixed.clone().into_iter()).is_err());
        fixed.extend(["--activation-config".into(), "/must-not-open/activation.json".into()]);
        assert!(parse_args(fixed.into_iter()).is_ok());
        let mut missing_client = fields;
        missing_client.drain(5..7);
        assert!(parse_args(missing_client.into_iter()).is_err());
    }
    #[test]
    fn inspection_workspace_root_is_explicit_without_provider_or_activation() {
        let fields=vec!["serve".to_owned(),existing_host_storage_startup::PATH.into(),"/must-not-open/storage.json".into(),
            existing_host_storage_startup::SHA256.into(),"a".repeat(64),existing_host_storage_startup::CLIENT.into(),
            "/must-not-open/client.json".into(),database_capacity_startup::ARGUMENT.into(),"b".repeat(64),
            database_capacity_startup::CANONICAL_ARGUMENT.into(),"c".repeat(64),
            existing_host_storage_startup::WORKSPACE_ROOT.into(),"/must-not-open/workspace".into()];
        assert!(parse_args(fields.clone().into_iter()).is_ok());
        let mut provider=fields.clone();provider.extend(["--provider-config".into(),"/must-not-open/provider.json".into()]);
        assert!(parse_args(provider.into_iter()).is_err());
        for key in [labd::provider_workspace::GEOMETRY_ARGUMENT,labd::provider_workspace::HASH_ARGUMENT] {
            let mut conflicting=fields.clone();conflicting.extend([key.into(),"must-not-open".into()]);
            assert!(parse_args(conflicting.into_iter()).is_err());
        }
        assert!(parse_args(["serve",existing_host_storage_startup::WORKSPACE_ROOT,"/must-not-open/workspace"]
            .into_iter().map(str::to_owned)).is_err());
    }

    #[test]
    fn administrative_arguments_are_closed_before_any_startup_input_branch() {
        let values = [labd::admin_registry_startup::MODE, "--db", "/must-not-open/lab.db",
            "--generation", "generated", "--token-file", "/must-not-open/token",
            "--listen", "127.0.0.1:8765", "--activation-config", "/must-not-open/operational.json"];
        let base = values.into_iter().map(str::to_owned).collect::<Vec<_>>();
        let (mode, fields) = parse_args(base.clone().into_iter()).unwrap();
        assert_eq!(mode, labd::admin_registry_startup::MODE);
        assert_eq!(fields.len(), 5);
        for flag in ["--tiny-config", "--fixed-tiny-config", "--provider-config", "--handoff-config", "--exposure-config",
            "--sandbox-worker-config", "--worker-tls-config", "--sandbox-systemd-startup",
            "--sandbox-systemd-administrative-selector", "--sandbox-enrollment-command-file",
            "--sandbox-enrollment-command-sha256", "--provisioning-systemd-startup"] {
            let mut mixed = base.clone(); mixed.extend([flag.into(), "/must-not-open/private".into()]);
            assert!(parse_args(mixed.into_iter()).is_err(), "{flag}");
        }
        let mut duplicate = base.clone(); duplicate.extend(["--db".into(), "/another".into()]);
        assert!(parse_args(duplicate.into_iter()).is_err());
        let mut arbitrary_source = base; arbitrary_source.extend(["--admin-source".into(), "/another".into()]);
        assert!(parse_args(arbitrary_source.into_iter()).is_err());
    }

    fn named_fields() -> BTreeMap<String,String> {
        BTreeMap::from([
            ("--sandbox-systemd-startup".into(),"v2".into()),
            ("--db".into(),"/selected/lab.db".into()),
            ("--generation".into(),"selected-generation".into()),
            ("--token-file".into(),"/selected/owner-token".into()),
        ])
    }

    #[test]
    fn provisioning_profile_is_distinct_from_legacy_and_named_sandbox_startup() {
        let mut fields=BTreeMap::from([
            (provisioning_startup::ARGUMENT.into(),"v1".into()),("--db".into(),"/generated/lab.db".into()),
            ("--generation".into(),"generated".into()),("--token-file".into(),"/generated/token".into()),
            ("--activation-config".into(),"/generated/activation".into()),
        ]);
        assert!(provisioning_startup::selected("serve",&fields).unwrap());
        assert!(named_startup_selection("serve",&fields).unwrap().is_none());
        assert!(explicit_enrollment_command("serve",&fields).unwrap().is_none());
        fields.insert("--sandbox-systemd-startup".into(),"v2".into());
        assert!(provisioning_startup::selected("serve",&fields).is_err());
        assert!(!provisioning_startup::selected("serve",&named_fields()).unwrap());
    }

    #[test]
    fn named_startup_is_explicit_and_never_falls_back_or_accepts_legacy_inputs() {
        use labd::systemd_sandbox_startup::SystemdStartupSelection as Selection;
        assert!(named_startup_selection("serve",&BTreeMap::new()).unwrap().is_none());
        let ordinary=named_fields();
        assert!(matches!(named_startup_selection("serve",&ordinary).unwrap(),Some(Selection::Ordinary)));
        for key in ["--sandbox-worker-config","--worker-tls-config",
            "--sandbox-enrollment-command-file","--sandbox-enrollment-command-sha256"] {
            let mut mixed=ordinary.clone();mixed.insert(key.into(),"must-not-open".into());
            assert!(named_startup_selection("serve",&mixed).is_err());
        }
        assert!(named_startup_selection("init",&ordinary).is_err());
        let mut unknown=ordinary.clone();unknown.insert("--sandbox-systemd-startup".into(),"v1".into());
        assert!(named_startup_selection("serve",&unknown).is_err());
        for key in ["--db","--generation","--token-file"] {
            let mut missing=ordinary.clone();missing.remove(key);
            assert!(named_startup_selection("serve",&missing).is_err());
        }
    }

    #[test]
    fn named_administration_selects_only_a_static_flag_not_a_command_or_hash() {
        use labd::systemd_sandbox_startup::SystemdStartupSelection as Selection;
        let mut fields=named_fields();
        for value in ["", "true", "/must-not-open", "aabb", "enroll"] {
            fields.insert("--sandbox-systemd-administrative-selector".into(),value.into());
            assert!(named_startup_selection("serve",&fields).is_err());
        }
        fields.insert("--sandbox-systemd-administrative-selector".into(),"explicit".into());
        assert!(matches!(named_startup_selection("serve",&fields).unwrap(),Some(Selection::AdministrativeEnrollment)));
        fields.remove("--sandbox-systemd-startup");
        assert!(named_startup_selection("serve",&fields).is_err());
    }

    #[tokio::test]
    async fn stop_signal_remains_visible_across_startup_and_service_receivers() {
        let (stop,mut startup)=tokio::sync::watch::channel(false);
        let mut service=startup.clone();
        stop.send(true).unwrap();
        tokio::time::timeout(std::time::Duration::from_millis(100),wait_for_stop(&mut startup)).await.unwrap();
        tokio::time::timeout(std::time::Duration::from_millis(100),wait_for_stop(&mut service)).await.unwrap();
        assert!(*startup.borrow());assert!(*service.borrow());
    }

    #[tokio::test]
    async fn listener_exit_preserves_ready_errors_and_recognizes_requested_stop() {
        for (stop_requested, listener_failed, expect_failure) in
            [(true, false, false), (false, false, true), (true, true, true)]
        {
            let (_sender, mut stop) = tokio::sync::watch::channel(stop_requested);
            let mut tasks = tokio::task::JoinSet::new();
            let task = tasks.spawn(async move {
                if listener_failed { Err(LabError::Storage("listener failure".into())) }
                else { Ok(()) }
            });
            while !task.is_finished() {
                tokio::task::yield_now().await;
            }
            let failure = wait_for_listener_exit(&mut tasks, &mut stop).await;
            assert_eq!(failure.is_some(), expect_failure);
            if listener_failed {
                assert!(matches!(failure, Some(LabError::Storage(message)) if message == "listener failure"));
            }
        }
    }

    #[test]
    fn mixed_source_import_cli_routes_only_complete_offline_selection() {
        let mut base=vec![labd::archive_maintenance::IMPORT_MODE.to_owned()];
        for (k,v) in [("--db","/fixed/db"),("--generation","selected"),("--plan-file","/fixed/plan"),("--expected-sequence","4")] {base.extend([k.into(),v.into()]);}
        base.extend(["--plan-sha256".into(),"a".repeat(64),"--expected-head".into(),"b".repeat(64)]);
        let(mode,fields)=parse_args(base.clone().into_iter()).unwrap();
        assert_eq!(mode,labd::archive_maintenance::IMPORT_MODE);assert_eq!(fields.len(),6);
        for flag in ["--listen","--token-file","--activation-config","--fixed-tiny-config"] {
            let mut extra=base.clone();extra.extend([flag.into(),"/must-not-open".into()]);assert!(parse_args(extra.into_iter()).is_err());
        }
        for mode in ["serve","init"] {let mut wrong=base.clone();wrong[0]=mode.into();assert!(parse_args(wrong.into_iter()).is_err());}
        let mut missing=base;missing.truncate(missing.len()-2);assert!(parse_args(missing.into_iter()).is_err());
    }

    #[test]
    fn storage_install_cli_modes_are_offline_and_closed() {
        for mode in [labd::storage_maintenance::DATABASE_MODE,labd::storage_maintenance::CANONICAL_MODE] {
            let fields=vec![mode.to_owned(),"--db".into(),"/never-open/db".into(),"--generation".into(),"selected".into(),"--plan-file".into(),"/never-open/plan".into(),"--plan-sha256".into(),"a".repeat(64),"--expected-head".into(),"b".repeat(64),"--expected-sequence".into(),"4".into()];
            assert_eq!(parse_args(fields.clone().into_iter()).unwrap().0,mode);
            let mut mixed=fields;mixed.extend(["--listen".into(),"127.0.0.1:1".into()]);assert!(parse_args(mixed.into_iter()).is_err());
        }
    }

    #[test]
    fn resource_package_planner_cli_is_explicit_offline_only() {
        let base=vec![labd::resource_planning::MODE.to_owned(),"--db".into(),"/fixed/db".into(),"--generation".into(),"g".into(),"--plan-file".into(),"/fixed/plan".into(),"--plan-sha256".into(),"a".repeat(64),"--expected-head".into(),"b".repeat(64),"--expected-sequence".into(),"4".into()];
        assert!(parse_args(base.clone().into_iter()).is_ok());
        let mut mixed=base.clone();mixed.extend(["--fixed-tiny-config".into(),"/never-open".into()]);assert!(parse_args(mixed.into_iter()).is_err());
        let mut serve=base;serve[0]="serve".into();assert!(parse_args(serve.into_iter()).is_err());
    }

    #[test]
    fn staged_policy_preparation_cli_cannot_mix_with_service() {
        let base=vec![labd::resource_planning::POLICY_MODE.to_owned(),"--db".into(),"/fixed/db".into(),"--generation".into(),"g".into(),"--plan-file".into(),"/fixed/plan".into(),"--plan-sha256".into(),"a".repeat(64),"--expected-head".into(),"b".repeat(64),"--expected-sequence".into(),"4".into()];
        assert!(parse_args(base.clone().into_iter()).is_ok());
        for flag in ["--token-file","--activation-config","--listen"] {let mut mixed=base.clone();mixed.extend([flag.into(),"/never-open".into()]);assert!(parse_args(mixed.into_iter()).is_err());}
    }

    #[test]
    fn ordinary_startup_has_no_implicit_enrollment() {
        assert!(explicit_enrollment_command("serve", &BTreeMap::new())
            .unwrap()
            .is_none());
        assert!(explicit_enrollment_command("init", &BTreeMap::new())
            .unwrap()
            .is_none());
    }

    #[test]
    fn workspace_flags_are_paired_serve_only_and_require_provider_selection() {
        let parse=|items:Vec<String>|parse_args(items.into_iter());
        let g=labd::provider_workspace::GEOMETRY_ARGUMENT.to_owned();
        let h=labd::provider_workspace::HASH_ARGUMENT.to_owned();
        let good=vec!["serve".into(),"--provider-config".into(),"/selected/provider.json".into(),
            g.clone(),"/selected/geometry.json".into(),h.clone(),"a".repeat(64)];
        assert!(parse(good.clone()).is_ok());
        let mut init=good.clone();init[0]="init".into();assert!(parse(init).is_err());
        assert!(parse(vec!["serve".into(),g,"/selected/geometry.json".into()]).is_err());
        assert!(parse(vec!["serve".into(),h,"a".repeat(64)]).is_err());
        let mut no_provider=good.clone();no_provider.drain(1..3);assert!(parse(no_provider).is_err());
        let mut invalid_hash=good;invalid_hash[6]="wrong".into();assert!(parse(invalid_hash).is_err());
    }

    #[test]
    fn enrollment_requires_complete_explicit_pins_serve_and_tls_before_any_store_action() {
        let root = tempfile::tempdir().unwrap();
        let file = root.path().canonicalize().unwrap().join("generated-command.json");
        let raw = serde_json::to_vec(&lab_core::Envelope {
            schema_version: 2,
            command_id: "generated-enrollment".into(),
            expected_head: None,
            preconditions: BTreeMap::new(),
            command_type: "remote_sandbox.enroll".into(),
            payload: serde_json::json!({"recipe_sha256":"a".repeat(64)}),
        })
        .unwrap();
        std::fs::write(&file, &raw).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
        let fields = BTreeMap::from([
            (
                "--sandbox-enrollment-command-file".into(),
                file.to_string_lossy().into_owned(),
            ),
            (
                "--sandbox-enrollment-command-sha256".into(),
                sagrada_lab::sha256(&raw),
            ),
            (
                "--sandbox-worker-config".into(),
                "/generated/worker-config".into(),
            ),
            ("--worker-tls-config".into(), "/generated/tls-config".into()),
        ]);
        let selected = explicit_enrollment_command("serve", &fields)
            .unwrap()
            .unwrap();
        assert_eq!(selected.command_id, "generated-enrollment");
        assert!(explicit_enrollment_command("init", &fields).is_err());
        for key in fields.keys() {
            let mut incomplete = fields.clone();
            incomplete.remove(key);
            assert!(explicit_enrollment_command("serve", &incomplete).is_err());
        }
        assert_eq!(std::fs::read(file).unwrap(), raw);
    }
}

#[cfg(target_os="linux")]
mod ohio_archive_admin;
