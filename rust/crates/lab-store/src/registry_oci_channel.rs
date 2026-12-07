//! Native ownership of the fixed OCI worker. Preparation occurs outside SQLite.
//! The child can touch the registry only after it receives a committed receipt.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
use super::{need, object, original, record, refused, retain, registry_oci_wire as wire,
    registry_policy::{self, QualifiedOciPublication}, Reference, VerifiedRegistryCommand};
use crate::{registry_protocol::Context, Receipt};
use lab_artifacts::ArchiveStore;
use lab_core::{admin_registry as ar, LabError};
use serde_json::Value;
#[cfg(target_os = "linux")]
use std::{ffi::CString, fs::{File, OpenOptions}, io::{Read, Write},
    os::{fd::{AsRawFd, FromRawFd, OwnedFd, RawFd}, unix::{fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream, process::CommandExt}}, path::Path, process::{Child, Command, Stdio}, sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH}};

const PYTHON: &str = "/usr/bin/python3.12";
const CA: &str = "/etc/ssl/certs/ca-certificates.crt";
// The service binds only the selected encrypted journal leaf at this path.
pub(super) const JOURNALS: &str = "/var/lib/research-lab-olmo-publication";
const UID: u32 = 11001;

#[cfg(target_os = "linux")]
fn clock() -> Result<u64, LabError> {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|t| t.as_secs()).map_err(|_| refused())
}

#[cfg(target_os = "linux")]
fn installed(path: &str, maximum: u64) -> Result<File, LabError> {
    let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW).open(path).map_err(|_| refused())?;
    let m = file.metadata().map_err(|_| refused())?;
    need(m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0 && (1..=maximum).contains(&m.len()))?;
    Ok(file)
}

#[cfg(target_os = "linux")]
fn journal(operation: &str) -> Result<File, LabError> {
    lab_core::validate_digest(operation)?;
    let root = Path::new(JOURNALS);
    need(root.canonicalize().map_err(|_| refused())? == root)?;
    let base = OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root).map_err(|_| refused())?;
    let m = base.metadata().map_err(|_| refused())?;
    need(m.uid() == UID && m.mode() & 0o777 == 0o700)?;
    let name = CString::new(operation).map_err(|_| refused())?;
    // An existing attempt directory is retained for reconciliation. A second
    // writer may never reset its journal, even before an acknowledgement.
    need(unsafe { libc::mkdirat(base.as_raw_fd(), name.as_ptr(), 0o700) } == 0)?;
    base.sync_all().map_err(|_| refused())?;
    let fd = unsafe { libc::openat(base.as_raw_fd(), name.as_ptr(),
        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC) };
    need(fd >= 0)?;
    Ok(unsafe { File::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn held_fd(fd: RawFd) -> Result<OwnedFd, LabError> {
    let result = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 20) };
    need(result >= 0)?;
    Ok(unsafe { OwnedFd::from_raw_fd(result) })
}

#[cfg(target_os = "linux")]
struct Worker(Child);
#[cfg(target_os = "linux")]
impl Drop for Worker {
    fn drop(&mut self) {
        // Closing/terminating an owned local process never negates a cloud effect.
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[cfg(target_os = "linux")]
fn spawn(protocol: wire::Protocol, channel: UnixStream, archive: File, password: File, journal: &File)
    -> Result<Worker, LabError> {
    need(unsafe { libc::geteuid() } == UID && unsafe { libc::getegid() } == UID)?;
    let ca = installed(CA, 512 * 1024)?;
    let python = installed(PYTHON, 128 << 20)?;
    let interpreter = held_fd(python.as_raw_fd())?;
    let selected = [channel.as_raw_fd(), archive.as_raw_fd(), password.as_raw_fd(), journal.as_raw_fd(), ca.as_raw_fd()];
    let fds: Vec<_> = selected.into_iter().map(held_fd).collect::<Result<_, _>>()?;
    let mut command = Command::new(format!("/proc/self/fd/{}", interpreter.as_raw_fd()));
    command.arg0(PYTHON).args(["-I","-S","-B","-c",protocol.source()]).env_clear().current_dir("/")
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            for (i, f) in fds.iter().enumerate() {
                if libc::dup2(f.as_raw_fd(), 3 + i as i32) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::syscall(libc::SYS_close_range, 8u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC) < 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS,1,0,0,0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    command.spawn().map(Worker).map_err(|_| refused())
}

#[cfg(target_os = "linux")]
fn write_frame(stream: &mut UnixStream, raw: &[u8]) -> Result<(), LabError> {
    need(!raw.is_empty() && raw.len() <= wire::MAX_FRAME)?;
    stream.write_all(&(raw.len() as u32).to_be_bytes()).and_then(|_| stream.write_all(raw)).map_err(|_| refused())
}

#[cfg(target_os = "linux")]
fn read_frame(stream: &mut UnixStream) -> Result<Vec<u8>, LabError> {
    let mut header = [0u8; 4];
    stream.read_exact(&mut header).map_err(|_| refused())?;
    let size = crate::registry_protocol::frame_prefix_length(&header, wire::MAX_FRAME)?;
    let mut raw = vec![0u8; size];
    stream.read_exact(&mut raw).map_err(|_| refused())?;
    Ok(raw)
}

#[cfg(target_os = "linux")]
pub(super) struct Prepared {
    policy: Arc<QualifiedOciPublication>, worker: Worker, stream: UnixStream,
    protocol: wire::Protocol,
    pub(super) operation: String, pub(super) original: Vec<u8>, expires: u64, response_bound: u64,
}
#[cfg(target_os = "linux")]
impl Prepared {
    pub(super) fn connect(context: Context, instrument: &ar::Instrument, policy: Arc<QualifiedOciPublication>,
        reservation: u64) -> Result<Self, LabError> {
        let view = policy.view();
        let protocol = wire::check_declaration(&instrument.purpose.declaration)?;
        need(instrument.purpose.declaration == view.declaration && view.generation == context.generation
            && view.session_sha256 == context.session_sha256)?;
        let now = clock()?;
        let expires = view.expires_unix_seconds.min(now.checked_add(u64::from(instrument.timeout_seconds)).ok_or_else(refused)?);
        need(expires > now && expires - now <= 3600)?;
        let operation = protocol.operation(&context)?;
        let request = wire::Request::new(protocol,context,&view.mandate_sha256,&view.credential_sha256,expires,reservation)?;
        let archive = policy.archive_descriptor()?;
        let password = policy.credential_descriptor()?;
        let parent = journal(&operation)?;
        let (mut stream, child) = UnixStream::pair().map_err(|_| refused())?;
        let timeout = Some(Duration::from_secs(expires-now));
        stream.set_write_timeout(timeout).and_then(|_| stream.set_read_timeout(timeout)).map_err(|_| refused())?;
        let worker = spawn(protocol,child,archive,password,&parent)?;
        write_frame(&mut stream,&record(&request)?)?;
        let original = read_frame(&mut stream)?;
        need(wire::Prepared::parse(&original)?.prepare == request)?;
        let selected = Self{policy,worker,stream,protocol,operation,original,expires,response_bound:instrument.maximum_response_bytes};
        selected.check()?;
        Ok(selected)
    }
    pub(super) fn check(&self) -> Result<(), LabError> {
        self.policy.check_current()?;
        need(clock()? < self.expires)
    }
    pub(super) fn release(mut self, consumed:&Receipt, archives:&ArchiveStore, verified:&VerifiedRegistryCommand)
        -> Result<Reference, LabError> {
        let raw = wire::release(&self.original,consumed)?;
        let release = retain(archives,&raw)?;
        let observed = (|| -> Result<Reference,LabError> {
            self.check()?;
            verified.check_before_release()?;
            write_frame(&mut self.stream,&raw)?;
            let reply = read_frame(&mut self.stream)?;
            let msg:Value = object(&reply)?;
            wire::verify_report(&msg,&self.original,&raw,self.response_bound)?;
            need(self.worker.0.wait().map_err(|_| refused())?.success())?;
            retain(archives,&reply)
        })();
        retain(archives,&record(&wire::Observation{profile:self.protocol.profile().into(),
            preparation_sha256:registry_policy::hash(&self.original),release,response:observed.ok()})?)
    }
}

pub(super) fn verify_result(raw:&[u8], prepared:&[u8], consumed:&Receipt, archives:&ArchiveStore, bound:u64)
    -> Result<(),LabError> {
    let manifest:wire::Observation=object(raw)?;
    let protocol = wire::Prepared::parse(prepared)?.protocol()?;
    need(manifest.profile==protocol.profile() && manifest.preparation_sha256==registry_policy::hash(prepared))?;
    let release=wire::release(prepared,consumed)?;
    need(original(archives,&manifest.release)?==release)?;
    if let Some(r)=manifest.response {
        let response=original(archives,&r)?;
        wire::verify_report(&object(&response)?,prepared,&release,bound)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::{engine::general_purpose::STANDARD, Engine};
    use serde_json::json;

    #[test]
    #[ignore = "requires the network-isolated prospective sender's original TLS journal"]
    fn capture_reopens_actual_linux_worker_fixture() {
        let path = std::env::var_os("OLMO_TLS_FIXTURE_ORIGINALS").unwrap();
        let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(fixture["scope"], "local_tls_fixture");
        assert_eq!(fixture["cloud_calls"], 0);
        let protocol = wire::Protocol::from_sender(fixture["sender_sha256"].as_str().unwrap()).unwrap();
        assert_eq!(protocol, wire::Protocol::Ecr);
        let raw = |name:&str| STANDARD.decode(fixture["fixture_originals"][name].as_str().unwrap()).unwrap();
        let prepared = raw("prepared.json");
        let accepted = raw("accepted.json");
        let private = raw("report.json");
        let mut returned:Value = object(&private).unwrap();
        assert_eq!(wire::Prepared::parse(&prepared).unwrap().protocol().unwrap(), protocol);
        assert_eq!(returned["outcome"], "published_readback");
        let release:Value = object(&accepted).unwrap();
        let c = &release["consumption"];
        let consumed = Receipt {command_id:c["command_id"].as_str().unwrap().into(),
            request_hash:c["request_hash"].as_str().unwrap().into(),sequence:c["sequence"].as_u64().unwrap(),
            head:c["head"].as_str().unwrap().into(),outcome:json!({})};
        assert_eq!(wire::release(&prepared, &consumed).unwrap(), accepted);
        returned["private_report"] = json!({"name":"report.json","sha256":registry_policy::hash(&private),
            "size_bytes":private.len()});
        let tmp = tempfile::tempdir().unwrap();
        let originals = ArchiveStore::create(&tmp.path().join("capture")).unwrap();
        let result = wire::Observation {profile:protocol.profile().into(),preparation_sha256:registry_policy::hash(&prepared),
            release:retain(&originals,&accepted).unwrap(),response:Some(retain(&originals,&record(&returned).unwrap()).unwrap())};
        assert!(verify_result(&record(&result).unwrap(),&prepared,&consumed,&originals,wire::MAX_FRAME as u64).is_ok());
    }
}
