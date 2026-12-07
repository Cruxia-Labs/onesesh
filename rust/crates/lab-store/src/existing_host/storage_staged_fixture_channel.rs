//! Disposable-root fixture transport. The channel custody is real; every host
//! fact in its response template is generated and is not host qualification.
//! This module is only compiled into the explicit Linux test harness.
use super::{invalid, need, record};
fn require_child_peer(stream: &std::os::unix::net::UnixStream) -> Result<(), LabError> {
    use std::os::fd::AsRawFd;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut n = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    need(
        unsafe {
            libc::getsockopt(
                stream.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut peer as *mut libc::ucred).cast(),
                &mut n,
            )
        } == 0
            && n as usize == std::mem::size_of::<libc::ucred>()
            && peer.pid > 0
            && peer.uid == 11001
            && peer.gid == 11001,
        "fixture client peer differs",
    )
}

use crate::{
    retired_source_checker::FileIdentity,
    tiny_host_observer::{ClientEnrollment, ObservedResponse},
};
use lab_core::LabError;
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixListener,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

// Generated fixture values receive an interval inside this exact exchange.
// These timestamps bind the test report; they are NOT measured host samples.
fn stamp_generated_intervals(
    response: &mut ObservedResponse,
    instant: u64,
    generated_wall_time: u64,
) -> Result<(), LabError> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    let read = |r: &ObservedResponse, name: &str| -> Result<serde_json::Value, LabError> {
        let p = r
            .originals
            .get(name)
            .ok_or_else(|| invalid("generated timed original absent"))?;
        let raw = STANDARD
            .decode(&p.body_base64)
            .map_err(|_| invalid("fixture base64"))?;
        lab_core::decode_record_json(&raw)
    };
    let put =
        |r: &mut ObservedResponse, name: &str, v: &serde_json::Value| -> Result<(), LabError> {
            let raw = record(v)?;
            need(raw.len() <= 32768, "generated original exceeds fixed bound")?;
            r.originals.insert(
                name.into(),
                crate::tiny_host_observer::Original {
                    sha256: sagrada_lab::sha256(&raw),
                    bytes: raw.len() as u64,
                    body_base64: STANDARD.encode(raw),
                },
            );
            Ok(())
        };
    if response.schema_version >= 4 {
        let mut v = read(response, "image_inspection")?;
        v["started_monotonic_ns"] = instant.into();
        v["completed_monotonic_ns"] = instant.into();
        put(response, "image_inspection", &v)?;
        let mut v = read(response, "worker_service_inspection")?;
        v["component"]["started_monotonic_ns"] = instant.into();
        v["component"]["completed_monotonic_ns"] = instant.into();
        put(response, "worker_service_inspection", &v)?;
    }
    if response.schema_version >= 5 {
        let mut v = read(response, "host_resources_inspection")?;
        v["started_monotonic_ns"] = instant.into();
        v["completed_monotonic_ns"] = instant.into();
        put(response, "host_resources_inspection", &v)?;
    }
    if response.schema_version == 6 {
        let mut window = read(response, "operating_window_inspection")?;
        let now = generated_wall_time;
        window["inspection_v1"]["observed_at_unix_seconds"] = now.into();
        window["engine_allowance_check"]["observed_at_unix_seconds"] = now.into();
        for retained in window["inspection_v1"]["retained_observation_references"]
            .as_array_mut()
            .ok_or_else(|| invalid("fixture retained reference array"))?
        {
            let at = retained["observed_at_unix_seconds"]
                .as_u64()
                .ok_or_else(|| invalid("fixture retained reference time"))?;
            let age = now
                .checked_sub(at)
                .ok_or_else(|| invalid("fixture clock moved backward"))?;
            need(
                age <= retained["maximum_age_seconds"]
                    .as_u64()
                    .ok_or_else(|| invalid("fixture reference age bound"))?,
                "fixture retained reference expired",
            )?;
            retained["computed_age_seconds"] = age.into();
        }
        put(response, "operating_window_inspection", &window)?;
        let mut v = read(response, "docker_endpoint_original")?;
        v["started_monotonic_ns"] = instant.into();
        v["completed_monotonic_ns"] = instant.into();
        put(response, "docker_endpoint_original", &v)?;
        let reference = &response.originals["docker_endpoint_original"];
        let mut v = read(response, "docker_endpoint_inspection")?;
        v["started_monotonic_ns"] = instant.into();
        v["completed_monotonic_ns"] = instant.into();
        v["source_body_sha256"] = reference.sha256.clone().into();
        v["source_body_bytes"] = reference.bytes.into();
        put(response, "docker_endpoint_inspection", &v)?;
    }
    Ok(())
}
pub(super) struct GeneratedRootChannel {
    listener: UnixListener,
    path: PathBuf,
}
impl GeneratedRootChannel {
    /// Call only in a fresh disposable root container before dropping the child
    /// to UID/GID 11001. Existing fixed paths are deliberately refused.
    pub(super) fn install(
        client: &mut ClientEnrollment,
        config_path: &Path,
    ) -> Result<Self, LabError> {
        need(
            unsafe { libc::geteuid() } == 0
                && std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref() == Ok("1")
                && Path::new("/root-drill").is_dir(),
            "generated channel requires disposable root drill",
        )?;
        let path = PathBuf::from("/run/onesesh-tiny-collector-v1/check.sock");
        let parent = path.parent().unwrap();
        fs::create_dir(parent)
            .map_err(|e| invalid(&format!("fresh fixture socket directory: {e}")))?;
        let own = |p: &Path, mode: u32| -> Result<(), LabError> {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes())
                .map_err(|_| invalid("fixture path"))?;
            need(
                unsafe { libc::chown(c.as_ptr(), 0, 11001) } == 0,
                "fixture chown failed",
            )?;
            fs::set_permissions(p, fs::Permissions::from_mode(mode))
                .map_err(|_| invalid("fixture mode failed"))
        };
        own(parent, 0o710)?;
        let listener =
            UnixListener::bind(&path).map_err(|_| invalid("fixture socket bind failed"))?;
        own(&path, 0o660)?;
        let identity = |p: &Path| -> Result<FileIdentity, LabError> {
            let m = fs::symlink_metadata(p).map_err(|_| invalid("fixture identity unavailable"))?;
            Ok(FileIdentity {
                device: m.dev(),
                inode: m.ino(),
            })
        };
        client.socket_path = path.clone();
        client.socket_identity = identity(&path)?;
        client.socket_directory_identity = identity(parent)?;
        client.client_uid = 11001;
        client.client_gid = 11001;
        let raw = record(client)?;
        need(raw.len() <= 16384, "fixture enrollment bound")?;
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o444)
            .open(config_path)
            .map_err(|_| invalid("fresh fixture config unavailable"))?;
        f.write_all(&raw)
            .and_then(|_| f.sync_all())
            .map_err(|_| invalid("fixture config publication failed"))?;
        Ok(Self { listener, path })
    }
    /// Serve one generated response through the unmodified client protocol.
    /// Expected request identities are fixed before reading the request. Only
    /// nonce and actual transport timestamps are filled from this exchange.
    pub(super) fn serve_one(&self, response: ObservedResponse) -> Result<(), LabError> {
        self.serve_one_at_barrier(response, || Ok(()))
    }
    /// Test-only barrier after authenticated attribution, before response.
    /// The original transport deadline is never extended by the callback.
    pub(super) fn serve_one_at_barrier(
        &self,
        mut response: ObservedResponse,
        barrier: impl FnOnce() -> Result<(), LabError>,
    ) -> Result<(), LabError> {
        self.listener
            .set_nonblocking(true)
            .map_err(|_| invalid("fixture nonblocking failed"))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let (mut stream, _) = loop {
            match self.listener.accept() {
                Ok(v) => break v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    need(Instant::now() < deadline, "fixture accept deadline")?;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(invalid("fixture accept failed")),
            }
        };
        require_child_peer(&stream)?;
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| invalid("fixture deadline"))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| invalid("fixture read timeout"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| invalid("fixture write timeout"))?;
        let started = crate::root_observation::monotonic_ns()?;
        let mut prefix = [0; 4];
        stream
            .read_exact(&mut prefix)
            .map_err(|_| invalid("fixture request prefix"))?;
        let size = u32::from_be_bytes(prefix) as usize;
        need(size > 0 && size <= 4096, "fixture request bound")?;
        let mut raw = vec![0; size];
        stream
            .read_exact(&mut raw)
            .map_err(|_| invalid("fixture request body"))?;
        let q: serde_json::Value = lab_core::decode_record_json(&raw)?;
        need(
            q.as_object().map(|o| o.len()) == Some(7)
                && q["schema_version"] == 1
                && q["profile"] == "fixed_tiny_preactivation_request_v1"
                && q["generation"] == response.generation
                && q["activation_sha256"] == response.activation_sha256
                && q["target_sha256"] == response.target_sha256
                && q["command_request_sha256"] == response.command_request_sha256,
            "fixture request attribution differs",
        )?;
        barrier()?;
        need(
            Instant::now() < deadline,
            "fixture barrier exceeded original deadline",
        )?;
        response.nonce = q["nonce"]
            .as_str()
            .ok_or_else(|| invalid("fixture nonce missing"))?
            .into();
        let wall = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| invalid("fixture wall clock"))?
            .as_secs();
        stamp_generated_intervals(&mut response, started, wall)?;
        response.started_monotonic_ns = started;
        response.completed_monotonic_ns = crate::root_observation::monotonic_ns()?;
        let bytes = record(&response)?;
        need(
            bytes.len() <= 131072,
            "complete generated response exceeds fixed bound",
        )?;
        stream
            .write_all(&(bytes.len() as u32).to_be_bytes())
            .and_then(|_| stream.write_all(&bytes))
            .map_err(|_| invalid("fixture response delivery"))?;
        need(
            Instant::now() < deadline,
            "fixture exchange exceeded deadline",
        )?;
        Ok(())
    }
    /// Only after child completion: post-exchange socket checks need the name.
    pub(super) fn cleanup(self) -> Result<(), LabError> {
        fs::remove_file(&self.path)
            .and_then(|_| fs::remove_dir(self.path.parent().unwrap()))
            .map_err(|_| invalid("fixture channel cleanup"))
    }
}

/// Separate fixed retired-source checker channel. It exercises the production
/// client authenticator with explicitly generated retirement observations.
pub(super) struct GeneratedRetirementChannel {
    listener: UnixListener,
    path: PathBuf,
}
impl GeneratedRetirementChannel {
    pub(super) fn install(
        client: &mut crate::retired_source_checker::ClientEnrollment,
        config: &Path,
    ) -> Result<Self, LabError> {
        need(
            unsafe { libc::geteuid() } == 0
                && std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref() == Ok("1")
                && Path::new("/root-drill").is_dir(),
            "retirement fixture requires disposable root",
        )?;
        let path = PathBuf::from("/run/onesesh-staged-fixture-checker/check.sock");
        let parent = path.parent().unwrap();
        fs::create_dir(parent)
            .map_err(|_| invalid("fresh retirement socket directory unavailable"))?;
        let own = |p: &Path, mode| -> Result<(), LabError> {
            use std::os::unix::ffi::OsStrExt;
            let c = std::ffi::CString::new(p.as_os_str().as_bytes())
                .map_err(|_| invalid("fixture path"))?;
            need(
                unsafe { libc::chown(c.as_ptr(), 0, 11001) } == 0,
                "fixture owner",
            )?;
            fs::set_permissions(p, fs::Permissions::from_mode(mode))
                .map_err(|_| invalid("fixture mode"))
        };
        own(parent, 0o710)?;
        let listener = UnixListener::bind(&path).map_err(|_| invalid("retirement fixture bind"))?;
        own(&path, 0o660)?;
        let id = |p: &Path| -> Result<FileIdentity, LabError> {
            let m = fs::symlink_metadata(p).map_err(|_| invalid("fixture metadata"))?;
            Ok(FileIdentity {
                device: m.dev(),
                inode: m.ino(),
            })
        };
        client.socket_path = path.clone();
        client.socket_identity = id(&path)?;
        client.socket_directory_identity = id(parent)?;
        client.client_uid = 11001;
        client.client_gid = 11001;
        let raw = record(client)?;
        need(raw.len() <= 16384, "retirement config bound")?;
        let mut f = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o444)
            .open(config)
            .map_err(|_| invalid("fresh retirement config"))?;
        f.write_all(&raw)
            .and_then(|_| f.sync_all())
            .map_err(|_| invalid("retirement fixture publication"))?;
        Ok(Self { listener, path })
    }
    pub(super) fn serve_one(
        &self,
        mut response: crate::retired_source_checker::ObservedResponse,
    ) -> Result<(), LabError> {
        self.listener
            .set_nonblocking(true)
            .map_err(|_| invalid("fixture nonblocking"))?;
        let deadline = Instant::now() + Duration::from_secs(30);
        let (mut stream, _) = loop {
            match self.listener.accept() {
                Ok(v) => break v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    need(Instant::now() < deadline, "retirement fixture deadline")?;
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => return Err(invalid("retirement fixture accept")),
            }
        };
        require_child_peer(&stream)?;
        let timeout = deadline
            .checked_duration_since(Instant::now())
            .ok_or_else(|| invalid("fixture deadline"))?;
        stream
            .set_read_timeout(Some(timeout))
            .map_err(|_| invalid("fixture timeout"))?;
        stream
            .set_write_timeout(Some(timeout))
            .map_err(|_| invalid("fixture timeout"))?;
        let started = crate::root_observation::monotonic_ns()?;
        let mut prefix = [0; 4];
        stream
            .read_exact(&mut prefix)
            .map_err(|_| invalid("fixture prefix"))?;
        let n = u32::from_be_bytes(prefix) as usize;
        need(n > 0 && n <= 4096, "fixture request limit")?;
        let mut raw = vec![0; n];
        stream
            .read_exact(&mut raw)
            .map_err(|_| invalid("fixture request"))?;
        let q: serde_json::Value = lab_core::decode_record_json(&raw)?;
        need(
            q.as_object().map(|o| o.len()) == Some(10)
                && q["schema_version"] == 1
                && q["profile"] == "retired_source_check_request_v1"
                && q["operation"] == "inspect_retired_access"
                && q["activation_sha256"] == response.activation_sha256
                && q["enrollment_sha256"] == response.enrollment_sha256
                && q["target_generation"] == response.target_generation
                && q["target_release_sha256"] == response.target_release_sha256
                && q["checker_config_sha256"] == response.checker_config_sha256
                && q["command_request_sha256"] == response.command_request_sha256,
            "retirement fixture attribution",
        )?;
        response.nonce = q["nonce"]
            .as_str()
            .ok_or_else(|| invalid("fixture nonce"))?
            .into();
        response.started_monotonic_ns = started;
        response.completed_monotonic_ns = crate::root_observation::monotonic_ns()?;
        let raw = record(&response)?;
        need(raw.len() <= 16384, "retirement response limit")?;
        stream
            .write_all(&(raw.len() as u32).to_be_bytes())
            .and_then(|_| stream.write_all(&raw))
            .map_err(|_| invalid("retirement response"))?;
        need(Instant::now() < deadline, "retirement exchange deadline")
    }
    pub(super) fn cleanup(self) -> Result<(), LabError> {
        fs::remove_file(&self.path)
            .and_then(|_| fs::remove_dir(self.path.parent().unwrap()))
            .map_err(|_| invalid("retirement fixture cleanup"))
    }
}

#[test]
fn generated_transport_intervals_keep_full_retained_validation() {
    let mut v: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/collector6/owned_components.json"
    ))
    .unwrap();
    let client: ClientEnrollment = serde_json::from_value(v["client"].take()).unwrap();
    let mut response: ObservedResponse = serde_json::from_value(v["response"].take()).unwrap();
    response.started_monotonic_ns = 1_000_000_000;
    response.completed_monotonic_ns = 1_000_000_100;
    stamp_generated_intervals(&mut response, 1_000_000_050, 1793931777).unwrap();
    crate::tiny_host_observer::verify_retained_v6(&record(&response).unwrap(), &client).unwrap();
}
