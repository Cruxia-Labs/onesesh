//! Explicit supervised OLMo startup. Captures the selected systemd descriptors
//! before spawning any threads; preparing or serving never dispatches a stage.
use lab_core::{olmo, LabError};
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
};
pub const COLLECTION_MODE: &str = "collect-paused-olmo-inspector";
pub const OFFLINE_COLLECTION_MODE:&str="recover-paused-olmo-inspector-frame";
pub const PATH_MODE:&str="serve-paused-olmo-path";
#[cfg(target_os="linux")]
#[path="olmo_path_courier.rs"]
mod path_fds;
pub const MODE: &str = "serve-olmo-campaign";
pub const CONFIG: &str = "--olmo-startup-file";
pub const CONFIG_SHA: &str = "--olmo-startup-sha256";
pub const WINDOW: &str = "--olmo-startup-window";
fn invalid() -> LabError {
    LabError::Invalid("Invalid supervised OLMo startup selection".into())
}
#[cfg(any(target_os = "linux", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Destination {
    Original,
    Enrolled,
    Replacement,
    Successor,
    Remaining,
}
#[cfg(any(target_os = "linux", test))]
fn check_destination_schema(value: &serde_json::Value) -> Result<Destination, LabError> {
    let host = value.get("lightsail_report_host");
    let disk = value.get("replacement_store");
    let window = value.get("replacement_role_window");
    let enrolled = host.is_some_and(serde_json::Value::is_object)
        && value["lightsail_translation"].is_object();
    let authority = value.get("successor_authority");
    if value.get("remaining_selection").is_some() {
        if value["schema"]=="olmo-supervised-systemd-startup/5" && value["remaining_selection"].is_object()
            && enrolled && disk.is_some_and(serde_json::Value::is_object)
            && window.is_some_and(serde_json::Value::is_object) && authority.is_some_and(serde_json::Value::is_object) {
            return Ok(Destination::Remaining);
        }
        return Err(invalid());
    }
    match value["schema"].as_str() {
        Some("olmo-supervised-systemd-startup/1") if host.is_none() && disk.is_none() && window.is_none() && authority.is_none() =>
            Ok(Destination::Original),
        Some("olmo-supervised-systemd-startup/2") if enrolled && disk.is_none() && window.is_none() && authority.is_none() =>
            Ok(Destination::Enrolled),
        Some("olmo-supervised-systemd-startup/3") if enrolled && disk.is_some_and(serde_json::Value::is_object)
            && window.is_some_and(serde_json::Value::is_object) && authority.is_none() =>
            Ok(Destination::Replacement),
        Some("olmo-supervised-systemd-startup/4") if enrolled && disk.is_some_and(serde_json::Value::is_object)
            && window.is_some_and(serde_json::Value::is_object) && authority.is_some_and(serde_json::Value::is_object) =>
            Ok(Destination::Successor),
        _ => Err(invalid()),
    }
}
pub fn selected(mode: &str, fields: &BTreeMap<String, String>) -> Result<bool, LabError> {
    if mode==PATH_MODE{
        if fields.len()!=2 || !fields.get(CONFIG).is_some_and(|p|std::path::Path::new(p).is_absolute()){
            return Err(invalid())
        }
        lab_core::validate_digest(fields.get(CONFIG_SHA).ok_or_else(invalid)?)?;
        return Ok(true)
    }
    if mode == COLLECTION_MODE || mode == OFFLINE_COLLECTION_MODE {
        let hash = fields.get(WINDOW).filter(|_| fields.len() == 1).ok_or_else(invalid)?;
        lab_core::validate_digest(hash)?;
        return Ok(true);
    }
    let selected = mode == MODE;
    if selected {
        if let Some(window) = fields.get(WINDOW) {
            if fields.len() != 1 {
                return Err(invalid());
            }
            lab_core::validate_digest(window)?;
            return Ok(true);
        }
        if fields.len() != 2
            || !fields.contains_key(CONFIG)
            || !fields.contains_key(CONFIG_SHA)
            || !std::path::Path::new(&fields[CONFIG]).is_absolute()
        {
            return Err(invalid());
        }
        lab_core::validate_digest(&fields[CONFIG_SHA])?;
    } else if fields.contains_key(CONFIG)
        || fields.contains_key(CONFIG_SHA)
        || fields.contains_key(WINDOW)
    {
        return Err(invalid());
    }
    Ok(selected)
}
#[cfg(target_os = "linux")]
mod installed {
    use super::*;
    use lab_store::{
        activation::FixedOperationalVerifier,
        replacement_storage::{GpuActivationEnrollment, GpuDiskCheckpoint, PausedDiskEnrollment},
        sandbox::native_socket::{NativeCheckpointSocket, OlmoProbeSocket},
        systemd_identity::{
            BusPathPin, Cancellation, ExpectedPhase, FilePin, FixedSystemdReader,
            SelectedBusCustody, SelectedUnit, ServiceRole,
        },
        systemd_inputs::{EnrollmentSelection, InputRole, NamedSystemdInputs, NamedTlsCustody},
        Store,
    };
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Pin {
        path: PathBuf,
        sha256: String,
    }
    impl Pin {
        fn selected(&self) -> Result<FilePin, LabError> {
            FilePin::new(&self.path, &self.sha256)
        }
        fn read(&self, cap: usize) -> Result<Vec<u8>, LabError> {
            lab_core::validate_digest(&self.sha256)?;
            let v = crate::worker_tls::private_read(&self.path, cap, false)?;
            if sagrada_lab::sha256(&v) != self.sha256 {
                return Err(invalid());
            }
            Ok(v)
        }
        fn manager_read(&self, cap: usize) -> Result<Vec<u8>, LabError> {
            lab_core::validate_digest(&self.sha256)?;
            let bytes = crate::worker_tls::manager_read(&self.path, cap)?;
            if sagrada_lab::sha256(&bytes) != self.sha256 {
                return Err(invalid());
            }
            Ok(bytes)
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct BusPath {
        device: u64,
        inode: u64,
        uid: u32,
        gid: u32,
        mode: u32,
    }
    impl BusPath {
        fn pin(&self) -> Result<BusPathPin, LabError> {
            BusPathPin::new(self.device, self.inode, self.uid, self.gid, self.mode)
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Bus {
        run: BusPath,
        directory: BusPath,
        socket: BusPath,
        pid: u32,
        uid: u32,
        gid: u32,
        busctl_sha256: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Service {
        name: String,
        fragment: Pin,
        drop_ins: Vec<Pin>,
        user: String,
        group: String,
        receiver_uid: u32,
        receiver_gid: u32,
        config: Pin,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct LightsailRoute {
        get_instance_response: Pin,
        witness_ipv4: std::net::Ipv4Addr,
        worker_egress_ipv4_cidrs: Vec<String>,
    }
    impl LightsailRoute {
        fn load(self, enrolled: bool) -> Result<lab_store::sandbox::olmo_listener::LightsailTranslation, LabError> {
            Ok(lab_store::sandbox::olmo_listener::LightsailTranslation {
                instance_response: if enrolled {
                    self.get_instance_response.manager_read(256 * 1024)?
                } else {
                    self.get_instance_response.read(256 * 1024)?
                },
                witness_ipv4: self.witness_ipv4,
                worker_egress_ipv4_cidrs: self.worker_egress_ipv4_cidrs,
            })
        }
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Selection {
        #[serde(rename = "schema")]
        _schema: String,
        database: PathBuf,
        generation: String,
        owner_token_file: PathBuf,
        owner_listen: SocketAddr,
        operational_verifier: Pin,
        tls_listen: SocketAddr,
        tls_config_sha256: String,
        tls_key_sha256: String,
        lightsail_translation: Option<LightsailRoute>,
        lightsail_report_host: Option<Pin>,
        replacement_store: Option<Pin>,
        successor_authority: Option<Pin>,
        remaining_selection: Option<Pin>,
        replacement_role_window: Option<lab_store::activation::FilePin>,
        bus: Bus,
        receivers: BTreeMap<olmo::Role, Service>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct ReplacementStore {
        #[serde(rename="schema")]
        _schema: String,
        successor_epoch: Option<lab_store::replacement_storage::CampaignWindowEpoch>,
        storage: PausedDiskEnrollment,
        enrollment: GpuActivationEnrollment,
        checkpoint: GpuDiskCheckpoint,
    }
    impl ReplacementStore {
        fn load(selection: &Pin, startup: &Selection) -> Result<(Self, Vec<u8>), LabError> {
            let raw = selection.manager_read(1024 * 1024)?;
            let value = lab_core::decode_record_json(&raw)?;
            if lab_core::canonical_record_bytes(&value)? != raw {
                return Err(invalid());
            }
            epoch_store_shape(&value, startup.successor_authority.is_some())?;
            let record: Self = serde_json::from_value(value).map_err(|_| invalid())?;
            if record.storage.database != startup.database
                || record.storage.cut.generation != startup.generation
                || record.checkpoint.database.tip.generation != startup.generation
            {
                return Err(invalid());
            }
            Ok((record, raw))
        }
    }

    fn collection_bus(b: &Bus) -> Result<FixedSystemdReader, LabError> {
FixedSystemdReader::new(
            &b.busctl_sha256,
            SelectedBusCustody::new(
                b.run.pin()?,
                b.directory.pin()?,
                b.socket.pin()?,
                b.pid,
                b.uid,
                b.gid,
            )?,
        )
    }

    fn campaign_receiver(role: olmo::Role, svc: Service, mgr: &FixedSystemdReader,
        units: &mut BTreeSet<String>, pids: &mut BTreeSet<u32>, sockets: &mut BTreeSet<String>
    ) -> Result<OlmoProbeSocket, LabError> {
            if !units.insert(svc.name.clone()) {
                return Err(invalid());
            }
            let bytes = svc.config.read(65536)?;
            let source = lab_core::decode_record_json(&bytes)?;
            let release = &source["release"];
            let exe = release["interpreter_path"].as_str().ok_or_else(invalid)?;
            let inode = FilePin::new(
                std::path::Path::new(exe),
                release["interpreter_sha256"].as_str().ok_or_else(invalid)?,
            )?;
            if !sockets.insert(
                source["socket_path"]
                    .as_str()
                    .ok_or_else(invalid)?
                    .to_string(),
            ) {
                return Err(invalid());
            }
            let argv = [
                exe,
                "-I",
                "-B",
                "-m",
                "research_lab.olmo_probe_sender",
                "3",
                "4",
                &svc.config.sha256,
            ]
            .into_iter()
            .map(str::to_owned)
            .collect();
            let drops = svc
                .drop_ins
                .iter()
                .map(Pin::selected)
                .collect::<Result<_, _>>()?;
            let unit = SelectedUnit::new(
                ServiceRole::Sidecar,
                &svc.name,
                svc.fragment.selected()?,
                drops,
                inode,
                argv,
                &svc.user,
                &svc.group,
            )?;
            let observed = mgr
                .observe(
                    &unit,
                    ExpectedPhase::NativeSidecarReady,
                    &Cancellation::new(),
                )
                .map_err(|e| {
                    LabError::Invalid(format!(
                        "OLMo sender {} refused ({})",
                        role.label(),
                        e.diagnostic_code()
                    ))
                })?;
            if !pids.insert(observed.main_pid()) {
                return Err(invalid());
            }
            let socket = OlmoProbeSocket::from_systemd(
                observed,
                &bytes,
                svc.receiver_uid,
                svc.receiver_gid,
            )?;
            if socket.role() != role {
                return Err(invalid());
            }
        Ok(socket)
    }
    include!("olmo_epoch_startup.inc");
    include!("remaining_olmo_startup.inc");
    include!("paused_inspector_collection.inc");
    include!("olmo_path_startup.inc");
    include!("post_campaign_episode/startup.inc");
    include!("post_campaign_episode/service_epoch.inc");
    include!("calibration_episode/startup.inc");
    include!("calibration_episode/service_epoch.inc");
    pub struct Startup {
        pub owner_listen: SocketAddr,
        pub pair: crate::ServiceRouters,
        pub tls: crate::worker_tls::PreparedWorkerTls,
    }
    fn selected_input(fields: &BTreeMap<String, String>) -> Result<Vec<u8>, LabError> {
        let Some(window) = fields.get(WINDOW) else {
            return Pin {
                path: PathBuf::from(&fields[CONFIG]),
                sha256: fields[CONFIG_SHA].clone(),
            }
            .read(256 * 1024);
        };
        // A systemd process has an actual PID before the manager can provide
        // its five PID-bound receiver configs. Keep the original process and
        // named descriptors alive, with no threads or listeners running.
        let pid = std::process::id();
        let ticks = NativeCheckpointSocket::observe_start_ticks(pid as i32)?;
        let file = PathBuf::from("/run/research-lab-olmo-campaign")
            .join(format!("{window}.{pid}.{ticks}.json"));
        let until = std::time::Instant::now() + std::time::Duration::from_secs(300);
        loop {
            match std::fs::symlink_metadata(&file) {
                Ok(_) => return crate::worker_tls::manager_read(&file, 256 * 1024),
                Err(e)
                    if e.kind() == std::io::ErrorKind::NotFound
                        && std::time::Instant::now() < until =>
                {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                }
                Err(_) => return Err(invalid()),
            }
        }
    }
    /// The caller guarantees exclusive ownership of the initial descriptor range,
    /// immediately after exec and before creating the Tokio runtime or other threads.
    pub unsafe fn capture(fields: &BTreeMap<String, String>) -> Result<Startup, LabError> {
        selected(MODE, fields)?;
        let raw = selected_input(fields)?;
        let value = lab_core::decode_record_json(&raw)?;
        if lab_core::canonical_record_bytes(&value)? != raw {
            return Err(invalid());
        }
        let destination = check_destination_schema(&value)?;
        let enrolled = destination != Destination::Original;
        if enrolled && fields.contains_key(CONFIG) {
            // Window selections already pass through manager_read.
            let verified = crate::worker_tls::manager_read(std::path::Path::new(&fields[CONFIG]), 256 * 1024)?;
            if verified != raw {
                return Err(invalid());
            }
        }
        let s: Selection = serde_json::from_value(value).map_err(|_| invalid())?;
        if !s.database.is_absolute()
            || !s.owner_token_file.is_absolute()
            || !s.owner_listen.ip().is_loopback()
            || s.owner_listen.port() == 0
            || s.receivers.keys().cloned().collect::<BTreeSet<_>>()
                != olmo::ROLES.into_iter().collect()
        {
            return Err(invalid());
        }
        lab_core::validate_id(&s.generation)?;
        let enrolled_host = s.lightsail_report_host.as_ref().map(|pin| {
            let bytes = pin.manager_read(8192)?;
            let machine = crate::worker_tls::manager_read(std::path::Path::new("/etc/machine-id"), 33)?;
            let id = std::str::from_utf8(&machine).map_err(|_| invalid())?;
            lab_store::sandbox::olmo_listener::EnrolledReportHost::from_manager_record(&bytes, id)
        }).transpose()?;
        let mut inputs =
            unsafe { NamedSystemdInputs::capture_once(EnrollmentSelection::olmo_report_tls()) }?;
        let listener = inputs.take_worker_listener(s.tls_listen)?;
        let tls_config = inputs.take_private(InputRole::WorkerTlsConfig, &s.tls_config_sha256)?;
        let tls_key = inputs.take_private(InputRole::WorkerTlsKey, &s.tls_key_sha256)?;
        if !inputs.remaining_roles().is_empty() {
            return Err(invalid());
        }
        let mut tls = crate::worker_tls::PreparedWorkerTls::prepare_named(
            listener,
            Arc::new(NamedTlsCustody::new(tls_config, tls_key)?),
        )?;
        let token = crate::read_token(&s.owner_token_file)?;
        if !crate::valid_private_service_token(&token) {
            return Err(invalid());
        }
        s.operational_verifier.read(1024 * 1024)?;
        let (mut store, verifier, role_fence) = match destination {
            Destination::Replacement | Destination::Successor | Destination::Remaining => {
                let store_pin = s.replacement_store.as_ref().ok_or_else(invalid)?;
                let (selected, manager_input) = ReplacementStore::load(store_pin, &s)?;
                let verifier = FixedOperationalVerifier::load_olmo_role_replacement(&s.operational_verifier.path)?;
                if verifier.configuration_sha256() != s.operational_verifier.sha256
                    || Some(verifier.document_sha256()) != selected.enrollment.policy_document["activation_sha256"].as_str()
                {
                    return Err(invalid());
                }
                let pin = s.replacement_role_window.clone().ok_or_else(invalid)?;
                let chosen = s.remaining_selection.as_ref().map(|s|remaining_selection(s,&pin)).transpose()?;
                let original_pin = chosen.as_ref().map_or(&pin, |(prior,_)| prior);
                let grant = load_epoch_grant(selected.successor_epoch.as_ref(), s.successor_authority.as_ref(), original_pin)?;
                let role_pin = original_pin.sha256.clone();
                let remaining = chosen.map(|(_,authority)|authority);
                let broker = lab_store::replacement_storage::cloud_fence::RoleFenceBroker::open(pin)?;
                let store = match (selected.successor_epoch, grant.as_deref()) {
                    (None, None) => Store::open_olmo_gpu_campaign_disk_clone(selected.storage, selected.enrollment, selected.checkpoint)?,
                    (Some(epoch), Some(grant)) => Store::open_olmo_gpu_campaign_continuation(selected.storage, selected.enrollment,
                        selected.checkpoint, Some((epoch, &role_pin, grant)),remaining)?,
                    _ => return Err(invalid()),
                };
                let verifier = verifier.bind_replacement_store(&store, &manager_input, &store_pin.sha256)?;
                (store, verifier, Some(Arc::new(broker)))
            }
            Destination::Original | Destination::Enrolled => (
                Store::open(&s.database, &s.generation)?,
                FixedOperationalVerifier::load(&s.operational_verifier.path)?,
                None,
            ),
        };
        s.operational_verifier.read(1024 * 1024)?;
        let mgr = collection_bus(&s.bus)?;
        let mut receivers = Vec::new();
        let mut units = BTreeSet::new();
        let mut pids = BTreeSet::new();
        let mut sockets = BTreeSet::new();
        for (role, svc) in s.receivers {
            let socket = campaign_receiver(role,svc,&mgr,&mut units,&mut pids,&mut sockets)?;
            receivers.push(socket);
        }
        store.check_olmo_startup_receivers(&receivers)?;
        tls.qualify_olmo_route_for_host(
            &mut store,
            s.lightsail_translation
                .map(|route| route.load(enrolled))
                .transpose()?,
            enrolled_host.as_ref(),
        )?;
        let pair = crate::olmo_campaign_pair(store, token, verifier, receivers, role_fence)
            .map_err(|e| e.into_parts().1)?;
        Ok(Startup {
            owner_listen: s.owner_listen,
            pair,
            tls,
        })
    }
}
#[cfg(target_os = "linux")]
pub use installed::{capture,prepare_calibration,prepare_episode,collect_paused,Startup,path_private,PathPrivate};

#[cfg(test)]
mod destination_tests {
    use super::{check_destination_schema, Destination};
    use serde_json::{json, Value};

    #[test]
    fn startup_destination_versions_select_original_or_separately_enrolled_translation() {
        let v1 = json!({"schema":"olmo-supervised-systemd-startup/1"});
        let translation = json!({"get_instance_response":{"path":"/manager/aws-response", "sha256":"b".repeat(64)},
                                 "witness_ipv4":"8.8.8.8", "worker_egress_ipv4_cidrs":["0.0.0.0/0"]});
        let binding = json!({"path":"/manager/enrolled-host", "sha256":"a".repeat(64)});
        assert_eq!(check_destination_schema(&v1).unwrap(), Destination::Original);
        let mut original_translated = v1.clone();
        original_translated["lightsail_translation"] = translation.clone();
        assert_eq!(check_destination_schema(&original_translated).unwrap(), Destination::Original);
        for unexpected in [Value::Null, binding.clone()] {
            original_translated["lightsail_report_host"] = unexpected;
            assert!(check_destination_schema(&original_translated).is_err());
        }
        let mut v2 = json!({"schema":"olmo-supervised-systemd-startup/2"});
        assert!(check_destination_schema(&v2).is_err());
        v2["lightsail_report_host"] = binding;
        assert!(check_destination_schema(&v2).is_err());
        v2["lightsail_translation"] = translation;
        assert_eq!(check_destination_schema(&v2).unwrap(), Destination::Enrolled);
        let mut replacement = v2.clone();
        replacement["schema"] = json!("olmo-supervised-systemd-startup/3");
        assert!(check_destination_schema(&replacement).is_err());
        replacement["replacement_store"] = json!({"path":"/manager/stopped-disk","sha256":"d".repeat(64)});
        assert!(check_destination_schema(&replacement).is_err());
        replacement["replacement_role_window"] = json!({"path":"/manager/role-window","sha256":"e".repeat(64)});
        assert_eq!(check_destination_schema(&replacement).unwrap(), Destination::Replacement);
        for old in [&v1, &v2] {
            for extra in [Value::Null, replacement["replacement_store"].clone()] {
                let mut ambiguous = old.clone();
                ambiguous["replacement_store"] = extra;
                assert!(check_destination_schema(&ambiguous).is_err());
            }
        }
        for key in ["lightsail_report_host","lightsail_translation","replacement_store","replacement_role_window"] {
            let mut missing = replacement.clone();
            missing[key] = Value::Null;
            assert!(check_destination_schema(&missing).is_err());
        }
        v2["lightsail_report_host"] = Value::Null;
        assert!(check_destination_schema(&v2).is_err());
        v2["schema"] = json!("olmo-supervised-systemd-startup/3");
        assert!(check_destination_schema(&v2).is_err());
    }
}
