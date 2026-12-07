//! Fixed read-only subinstrument of the authenticated Tiny collector service.
//! Reads the installed root-owned profile and the actual held ext4 objects.
//! Produces an observation only; it cannot enroll a policy or construct a proof.
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[path = "fixed_tiny_storage_observer/canonical.rs"]
mod canonical;
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
mod linux {
    use super::canonical;
    use lab_store::existing_host::ext4_backing::{HeldBacking, JournalMeasurement, VolumePairObservation};
    use serde::{Deserialize, Serialize};
    use std::{
        fs::{File, OpenOptions},
        io::{self, Read},
        os::{fd::{AsRawFd, FromRawFd}, unix::fs::{MetadataExt, OpenOptionsExt}},
        path::{Component, Path},
    };

    const CONFIG: &str = "/etc/onesesh-tiny-collector-v1.json";
    const PARENT: &str = "/srv/research-lab-private/onesesh-tiny-journal-v1";
    const BYTES: u64 = 512 * 1024 * 1024;
    const LIMIT: u64 = 16384;
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Config {
        schema_version: u32,
        profile: String,
        collector_release_sha256: String,
        generation: String,
        activation_sha256: String,
        target_sha256: String,
        coordinator: Coordinator,
        observer: Observer,
        journal: Journal,
        worker_package: Package,
        #[serde(default)]
        canonical_storage: Option<canonical::Selection>,
        #[serde(default)]
        physical_volumes: Option<PhysicalSelection>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct PhysicalSelection { profile: String }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Coordinator { unit: String, uid: u32, gid: u32, executable_sha256: String }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Observer { path: String, sha256: String }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Journal { backing_parent: String, backing_bytes: u64 }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Package { manifest_path: String, manifest_sha256: String }
    #[derive(Serialize)]
    struct ResultRecord {
        schema_version: u32,
        profile: &'static str,
        collector_configuration_sha256: String,
        status: &'static str,
        code: &'static str,
        first: Option<JournalMeasurement>,
        last: Option<JournalMeasurement>,
        #[serde(skip_serializing_if = "Option::is_none")]
        canonical_storage: Option<CanonicalResult>,
        #[serde(skip_serializing_if = "Option::is_none")]
        physical_volumes: Option<PhysicalResult>,
    }
    #[derive(Serialize)]
    struct PhysicalResult {
        status: &'static str, code: &'static str,
        first: Option<VolumePairObservation>, last: Option<VolumePairObservation>,
    }
    #[derive(Serialize)]
    struct CanonicalResult {
        status: &'static str, code: &'static str,
        observation: Option<canonical::Observation>,
    }

    fn need(ok: bool) -> io::Result<()> {
        if ok { Ok(()) } else { Err(io::ErrorKind::InvalidData.into()) }
    }

    fn protected_directory(path: &Path) -> io::Result<File> {
        need(path.is_absolute())?;
        let mut current = File::open("/")?;
        for part in path.components().skip(1) {
            let Component::Normal(name) = part else { return Err(io::ErrorKind::InvalidData.into()) };
            let m = current.metadata()?;
            need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
            let name = std::ffi::CString::new(name.as_encoded_bytes())?;
            let fd = unsafe { libc::openat(current.as_raw_fd(), name.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
            if fd < 0 { return Err(io::Error::last_os_error()) }
            current = unsafe { File::from_raw_fd(fd) };
        }
        let m = current.metadata()?;
        need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
        Ok(current)
    }

    fn config_bytes() -> io::Result<Vec<u8>> {
        let parent = protected_directory(Path::new("/etc"))?;
        let fd = unsafe { libc::openat(parent.as_raw_fd(), c"onesesh-tiny-collector-v1.json".as_ptr(),
            libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
        if fd < 0 { return Err(io::Error::last_os_error()) }
        let file = unsafe { File::from_raw_fd(fd) };
        let before = file.metadata()?;
        need(before.is_file() && before.uid() == 0 && before.nlink() == 1
            && before.mode() & 0o022 == 0 && before.len() > 0 && before.len() <= LIMIT)?;
        let mut raw = vec![];
        (&file).take(LIMIT + 1).read_to_end(&mut raw)?;
        let after = file.metadata()?;
        need(raw.len() as u64 == before.len() && after.len() == before.len()
            && after.mtime_nsec() == before.mtime_nsec() && after.mtime() == before.mtime()
            && after.ctime_nsec() == before.ctime_nsec() && after.ctime() == before.ctime())?;
        Ok(raw)
    }

    fn configuration(raw: &[u8]) -> io::Result<Config> {
        fn invalid<T>(_: T) -> io::Error { io::ErrorKind::InvalidData.into() }
        let value = lab_core::decode_record_json(raw).map_err(invalid)?;
        need(lab_core::canonical_record_bytes(&value).map_err(invalid)? == raw)?;
        let has_canonical = value.get("canonical_storage").is_some();
        let has_physical = value.get("physical_volumes").is_some();
        let c: Config = serde_json::from_value(value).map_err(invalid)?;
        need(((c.schema_version == 1 && c.profile == "fixed_tiny_collector_configuration_v1"
                && !has_canonical && !has_physical)
            || (c.schema_version == 2 && c.profile == "fixed_tiny_collector_configuration_v2"
                && c.canonical_storage.is_some() && !has_physical)
            || (c.schema_version == 3 && c.profile == "fixed_tiny_collector_configuration_v3"
                && c.canonical_storage.is_some() && c.physical_volumes.as_ref()
                    .is_some_and(|s| s.profile == "held_ext4_volumes_v1")))
            && c.journal.backing_parent == PARENT && c.journal.backing_bytes == BYTES
            && (c.worker_package.manifest_path == "/opt/onesesh-tiny-host-v2/manifest.json"
                || (c.schema_version == 3
                    && c.worker_package.manifest_path == "/opt/onesesh-tiny-host-policy-v1/manifest.json"))
            && !c.generation.is_empty() && c.generation.len() <= 128
            && c.coordinator.unit.ends_with(".service") && !c.coordinator.unit.contains('/')
            && (1..u32::MAX).contains(&c.coordinator.uid)
            && (1..u32::MAX).contains(&c.coordinator.gid))?;
        for h in [&c.collector_release_sha256, &c.activation_sha256, &c.target_sha256,
                  &c.coordinator.executable_sha256, &c.observer.sha256,
                  &c.worker_package.manifest_sha256] {
            lab_core::validate_digest(h).map_err(invalid)?;
        }
        need(c.observer.path == format!("/opt/onesesh-tiny-collector-v1/{}/storage-observer", c.observer.sha256))?;
        if let Some(selection) = &c.canonical_storage { selection.validate()?; }
        Ok(c)
    }

    fn measurements() -> io::Result<(JournalMeasurement, JournalMeasurement)> {
        let parent = protected_directory(Path::new(PARENT))?;
        let backing = HeldBacking::open(&parent, BYTES)?;
        let journal = backing.hold_journal()?;
        let first = journal.reobserve()?;
        let last = journal.reobserve()?;
        need(first.backing.allocation == last.backing.allocation && first.journal == last.journal)?;
        Ok((first, last))
    }

    fn volume_measurements() -> io::Result<(VolumePairObservation, VolumePairObservation)> {
        let parent = protected_directory(Path::new(PARENT))?;
        let backing = HeldBacking::open(&parent, BYTES)?;
        let journal = backing.hold_journal()?;
        journal.reobserve_volumes()
    }

    pub fn run() -> io::Result<()> {
        need(std::env::args_os().count() == 1 && unsafe { libc::geteuid() } == 0)?;
        let raw = config_bytes()?;
        let c = configuration(&raw)?;
        // The wrapper already executes a held, hash-checked FD. Independently bind
        // this process's actual executable to the same protected installation.
        let file = OpenOptions::new().read(true).custom_flags(libc::O_CLOEXEC).open("/proc/self/exe")?;
        need(file.metadata()?.len() <= 32 * 1024 * 1024)?;
        let mut exe = vec![];
        file.take(32 * 1024 * 1024 + 1).read_to_end(&mut exe)?;
        need(exe.len() <= 32 * 1024 * 1024 && sagrada_lab::sha256(&exe) == c.observer.sha256)?;
        let mut record = ResultRecord {
            schema_version: 1, profile: "fixed_tiny_storage_observation_v1",
            collector_configuration_sha256: sagrada_lab::sha256(&raw),
            status: "unavailable", code: "physical_observer_unavailable", first: None, last: None,
            canonical_storage: None, physical_volumes: None,
        };
        match measurements() {
            Ok((first, last)) => {
                record.status = "matched";
                record.code = "held_journal_observed";
                record.first = Some(first);
                record.last = Some(last);
            }
            Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) => (),
            Err(_) => { record.status = "mismatch"; record.code = "physical_observer_refused"; }
        }
        if let Some(selection) = &c.canonical_storage {
            record.schema_version = 2;
            record.profile = "fixed_tiny_storage_observation_v2";
            record.canonical_storage = Some(match canonical::acquire(selection, c.coordinator.uid, &c.generation) {
                Ok(observation) => CanonicalResult {status:"matched",code:"held_canonical_storage_observed",observation:Some(observation)},
                Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied) =>
                    CanonicalResult {status:"unavailable",code:"canonical_storage_observation_unavailable",observation:None},
                Err(_) => CanonicalResult {status:"mismatch",code:"canonical_storage_observer_refused",observation:None},
            });
        }
        if c.physical_volumes.is_some() {
            record.schema_version = 3;
            record.profile = "fixed_tiny_storage_observation_v3";
            record.physical_volumes = Some(match volume_measurements() {
                Ok((first,last)) => PhysicalResult {status:"matched",code:"held_ext4_volumes_observed",
                    first:Some(first),last:Some(last)},
                Err(e) if matches!(e.kind(), io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                    | io::ErrorKind::Unsupported) => PhysicalResult {status:"unavailable",
                    code:"physical_volume_observation_unavailable",first:None,last:None},
                Err(_) => PhysicalResult {status:"mismatch",code:"physical_volume_observer_refused",first:None,last:None},
            });
        }
        need(config_bytes()? == raw)?;
        let value = serde_json::to_value(record).map_err(|_| io::ErrorKind::InvalidData)?;
        let bytes = lab_core::canonical_record_bytes(&value).map_err(|_| io::ErrorKind::InvalidData)?;
        need(!bytes.is_empty() && bytes.len() <= 32768)?;
        use std::io::Write;
        std::io::stdout().lock().write_all(&bytes)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use serde_json::json;

        fn candidate() -> serde_json::Value {
            json!({"schema_version":1,"profile":"fixed_tiny_collector_configuration_v1",
                "collector_release_sha256":"a".repeat(64),"generation":"generation-1",
                "activation_sha256":"b".repeat(64),"target_sha256":"c".repeat(64),
                "coordinator":{"unit":"lab.service","uid":11001,"gid":11001,"executable_sha256":"d".repeat(64)},
                "observer":{"path":format!("/opt/onesesh-tiny-collector-v1/{}/storage-observer","e".repeat(64)),"sha256":"e".repeat(64)},
                "journal":{"backing_parent":PARENT,"backing_bytes":BYTES},
                "worker_package":{"manifest_path":"/opt/onesesh-tiny-host-v2/manifest.json","manifest_sha256":"f".repeat(64)}})
        }
        fn raw(v: &serde_json::Value) -> Vec<u8> { lab_core::canonical_record_bytes(v).unwrap() }
        #[test]
        fn canonical_acquisition_is_explicit_version_two_only() {
            let mut v=candidate();
            v["canonical_storage"]=json!({"database_path":"/srv/research-lab-private/x/lab.db",
                "artifacts_path":"/srv/research-lab-private/x/artifacts",
                "provider_private_path":"/srv/research-lab-private/x/provider",
                "legacy_private_path":"/srv/research-lab-private/x/legacy",
                "database_profile_sha256":"1".repeat(64)});
            assert!(configuration(&raw(&v)).is_err());
            v["schema_version"]=json!(2);v["profile"]=json!("fixed_tiny_collector_configuration_v2");
            assert!(configuration(&raw(&v)).is_ok());
            v["canonical_storage"]["status"]=json!("matched");assert!(configuration(&raw(&v)).is_err());
            v["canonical_storage"]=json!(null);assert!(configuration(&raw(&v)).is_err());
            v=candidate();v["canonical_storage"]=json!(null);assert!(configuration(&raw(&v)).is_err());
        }
        #[test]
        fn exact_profile_never_takes_paths_from_a_request() {
            let v = candidate();
            assert!(configuration(&raw(&v)).is_ok());
            for pointer in ["/journal/backing_parent", "/observer/path", "/worker_package/manifest_path"] {
                let mut changed = v.clone();
                *changed.pointer_mut(pointer).unwrap() = json!("/tmp/owner-selected");
                assert!(configuration(&raw(&changed)).is_err());
            }
            let mut changed = v.clone(); changed["journal"]["backing_bytes"] = json!(33554432);
            assert!(configuration(&raw(&changed)).is_err());
            let mut changed = v.clone(); changed["measurement"] = json!({"available":BYTES});
            assert!(configuration(&raw(&changed)).is_err());
            let mut bytes = raw(&v); bytes.push(b'\n');
            assert!(configuration(&bytes).is_err());
        }
        #[test]
        fn volume_identity_is_explicit_version_three_without_selected_paths() {
            let mut v=candidate();
            v["schema_version"]=json!(3);v["profile"]=json!("fixed_tiny_collector_configuration_v3");
            v["canonical_storage"]=json!({"database_path":"/srv/research-lab-private/x/lab.db",
                "artifacts_path":"/srv/research-lab-private/x/artifacts",
                "provider_private_path":"/srv/research-lab-private/x/provider",
                "legacy_private_path":"/srv/research-lab-private/x/legacy",
                "database_profile_sha256":"1".repeat(64)});
            assert!(configuration(&raw(&v)).is_err());
            v["physical_volumes"]=json!({"profile":"held_ext4_volumes_v1"});
            assert!(configuration(&raw(&v)).is_ok());
            let good=v.clone();
            v["worker_package"]["manifest_path"] = json!("/opt/onesesh-tiny-host-policy-v1/manifest.json");
            assert!(configuration(&raw(&v)).is_ok());
            v["schema_version"] = json!(2);
            v["profile"] = json!("fixed_tiny_collector_configuration_v2");
            v.as_object_mut().unwrap().remove("physical_volumes");
            assert!(configuration(&raw(&v)).is_err());
            v = good.clone();
            v["physical_volumes"]["path"]=json!("/tmp/arbitrary");assert!(configuration(&raw(&v)).is_err());
            v=good.clone();v["physical_volumes"]=json!(null);assert!(configuration(&raw(&v)).is_err());
            v=good.clone();v["schema_version"]=json!(2);v["profile"]=json!("fixed_tiny_collector_configuration_v2");
            assert!(configuration(&raw(&v)).is_err());
            v=good;v["physical_volumes"]["profile"]=json!("claimed_volume");assert!(configuration(&raw(&v)).is_err());
        }
    }
}

fn main() {
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    if linux::run().is_ok() { return; }
    eprintln!("fixed storage observation unavailable");
    std::process::exit(1);
}
