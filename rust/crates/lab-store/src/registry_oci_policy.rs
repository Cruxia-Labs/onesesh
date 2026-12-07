//! Single-target eligibility for the owner-approved OLMo OCI publication.
//! A root mandate selects bounds. A streaming held archive, the live native
//! owner and a fresh finite root observation supply the facts. A serialized
//! view never reconstitutes the lease or a financial reservation.
use super::{decode, error, hash, need, record, RegistryPolicyContext};
use crate::admin_registry_execution::registry_oci_wire::Protocol;
use crate::admin_registry_source::AdministrativeRuntime;
use lab_core::{admin_registry as ar, LabError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MANDATE: &str = "/etc/research-lab/admin-olmo-oci-publication-v2.json";
const CONSOLE: &str = "/opt/research-lab-olmo-oci-v2/registry_oci_cloudshell.py";
const CONSOLE_SOURCE: &[u8] = include_bytes!("registry_oci_cloudshell.py");
const ISSUER: &str = "/opt/research-lab-olmo-oci-v2/issue_credential.py";
const ISSUER_SOURCE: &[u8] = include_bytes!("registry_oci_policy_issuer.py");
const OBSERVER: &str = "/opt/research-lab-olmo-oci-v2/observe_eligibility.py";
const SOCKET: &str = "/run/research-lab-olmo-oci-eligibility-v2/observe.sock";
const ARCHIVE_SHA: &str = "82412723694d96fc159b0a7baa43b4bb5d674625c7c8daff925d2f82d0b2c3e8";
const INDEX: &str = "ff4877d382d3ddeffdca862ae5770ad52285aae753ec2ab00e4bae5e7120e3d5";
const MANIFEST: &str = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";
const CONFIG: &str = "4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7";
const SIZE: u64 = 4_247_121_920;
const CAP: u64 = 5_000_000_000;
const PUBLICATION_CAP: i64 = 2_000_000_000;
const JOINT_BINDING: &str = "d80b92c49b58a878414da8fd4ac9e81cb11f969c3b7f197e36e6f195c9b35958";
const SCOPE: &str = "publication_first_modal_import_and_first_month_of_registry_storage";
const PROFILE: &str = "administrative_ecr_oci_archive_publication_v2";
const SOURCE: &[u8] = include_bytes!("registry_oci_policy_observer.py");

fn installed_sender(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Legacy => "/opt/research-lab-olmo-oci-v2/olmo_oci_publication.py",
        Protocol::Ecr => "/opt/research-lab-olmo-oci-v2/olmo_oci_publication_v2.py",
    }
}

/// Stable, nonrecursive physical sender definition. The per-operation mandate
/// and financial enrollment are separate originals.
fn sender_config_bytes(protocol: Protocol, source: &str) -> Result<Vec<u8>, LabError> {
    record(
        &serde_json::json!({"schema_version":2,"profile":"fixed_olmo_oci_sender_configuration_v2",
        "transport_profile":protocol.profile(),"publisher_sha256":source,"account":ar::ACCOUNT,
        "region":ar::REGION,"repository":ar::REPOSITORY,"platform":"linux/amd64","index_sha256":INDEX,
        "manifest_sha256":MANIFEST,"config_sha256":CONFIG,"destination_tag":format!("sha256-{MANIFEST}"),
        "archive_sha256":ARCHIVE_SHA,"archive_bytes":SIZE,"descriptor_roles":{
          "3":"native_private_socket","4":"qualified_archive","5":"sealed_enrolled_ecr_password",
          "6":"private_attempt_journal","7":"pinned_tls_ca_bundle"}}),
    )
}
pub fn oci_sender_config_bytes() -> Result<Vec<u8>, LabError> {
    sender_config_bytes(
        Protocol::Legacy,
        &hash(Protocol::Legacy.source().as_bytes()),
    )
}
pub fn oci_sender_config_sha256() -> Result<String, LabError> {
    Ok(hash(&oci_sender_config_bytes()?))
}
pub fn oci_sender_config_sha256_for(source_sha256: &str) -> Result<String, LabError> {
    let protocol = Protocol::from_sender(source_sha256)?;
    Ok(hash(&sender_config_bytes(protocol, source_sha256)?))
}

fn retained_protocol(sender: &str, config: &str) -> Result<Protocol, LabError> {
    // Historical /1 originals carry the enrolled source bytes and configuration.
    let protocol = if sender == hash(Protocol::Ecr.source().as_bytes()) {
        Protocol::Ecr
    } else {
        Protocol::Legacy
    };
    need(hash(&sender_config_bytes(protocol, sender)?) == config)?;
    Ok(protocol)
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Mandate {
    schema_version: u32,
    profile: String,
    generation: String,
    declaration: ar::Declaration,
    document_template: serde_json::Value,
    source_fence_sha256: String,
    joint_budget_scope: String,
    joint_budget_cap_nano_usd: u64,
    // The canonical owner provides and durably deduplicates this shared budget binding.
    joint_budget_binding_sha256: String,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    observer_selection_sha256: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    profile: String,
    challenge_sha256: String,
    mandate_sha256: String,
    session_sha256: String,
    selection_sha256: String,
    permission_sha256: String,
    principal_sha256: String,
    enrollment_sha256: String,
    credential_sha256: String,
    originals_sha256: String,
    console_original: super::Raw,
    originals_index: super::Raw,
    token_expires_unix_seconds: u64,
    iam_expires_unix_seconds: u64,
    observed_from_unix_seconds: u64,
    observed_until_unix_seconds: u64,
}

/// Public nonsecret audit record. Only a live opaque qualification admits a recheck.
#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct OciPublicationView {
    pub generation: String,
    pub session_sha256: String,
    pub owner_source_sha256: String,
    pub mandate_sha256: String,
    pub declaration: ar::Declaration,
    pub archive_sha256: String,
    pub archive_bytes: u64,
    pub transport_profile: String,
    pub joint_budget_binding_sha256: String,
    pub joint_budget_cap_nano_usd: u64,
    pub publication_maximum_reservation_nano_usd: i64,
    pub joint_budget_scope: String,
    pub credential_sha256: String,
    pub observer_originals_sha256: String,
    pub observed_from_unix_seconds: u64,
    pub observed_until_unix_seconds: u64,
    pub expires_unix_seconds: u64,
}

#[derive(PartialEq, Eq)]
struct FileStamp {
    dev: u64,
    ino: u64,
    uid: u32,
    gid: u32,
    mode: u32,
    links: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}
impl From<&Metadata> for FileStamp {
    fn from(m: &Metadata) -> Self {
        Self {
            dev: m.dev(),
            ino: m.ino(),
            uid: m.uid(),
            gid: m.gid(),
            mode: m.mode(),
            links: m.nlink(),
            bytes: m.len(),
            modified: (m.mtime(), m.mtime_nsec()),
            changed: (m.ctime(), m.ctime_nsec()),
        }
    }
}
struct Held {
    file: File,
    path: PathBuf,
    stamp: FileStamp,
    parents: Vec<(PathBuf, u64, u64, u32, u32, u32)>,
}
impl Held {
    fn open(path: &str, gid: u32, mode: u32, max: u64) -> Result<Self, LabError> {
        let path = Path::new(path);
        let mut parents = vec![];
        for parent in path.ancestors().skip(1) {
            let m = fs::symlink_metadata(parent).map_err(|_| error())?;
            need(m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0)?;
            parents.push((
                parent.to_owned(),
                m.dev(),
                m.ino(),
                m.uid(),
                m.gid(),
                m.mode(),
            ));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| error())?;
        let m = file.metadata().map_err(|_| error())?;
        need(
            m.is_file()
                && m.uid() == 0
                && m.gid() == gid
                && m.mode() & 0o7777 == mode
                && m.nlink() == 1
                && m.len() > 0
                && m.len() <= max,
        )?;
        let h = Self {
            file,
            path: path.to_owned(),
            stamp: FileStamp::from(&m),
            parents,
        };
        h.check()?;
        Ok(h)
    }
    fn check(&self) -> Result<(), LabError> {
        for (path, dev, ino, uid, gid, mode) in &self.parents {
            let m = fs::symlink_metadata(path).map_err(|_| error())?;
            need(
                (m.dev(), m.ino(), m.uid(), m.gid(), m.mode()) == (*dev, *ino, *uid, *gid, *mode),
            )?;
        }
        for m in [self.file.metadata(), fs::symlink_metadata(&self.path)] {
            need(FileStamp::from(&m.map_err(|_| error())?) == self.stamp)?;
        }
        Ok(())
    }
    fn small(&self) -> Result<Vec<u8>, LabError> {
        use std::os::unix::fs::FileExt;
        self.check()?;
        need(self.stamp.bytes <= 256 * 1024)?;
        let mut b = vec![0; self.stamp.bytes as usize];
        self.file.read_exact_at(&mut b, 0).map_err(|_| error())?;
        self.check()?;
        Ok(b)
    }
}
fn measure(mut reader: impl Read, size: u64, expected: &str) -> Result<(), LabError> {
    let mut buf = vec![0; 1024 * 1024];
    let mut hash = Sha256::new();
    let mut bytes = 0;
    loop {
        let n = reader.read(&mut buf).map_err(|_| error())?;
        if n == 0 {
            break;
        }
        bytes += n as u64;
        need(bytes <= size)?;
        hash.update(&buf[..n]);
    }
    need(bytes == size && format!("{:x}", hash.finalize()) == expected)
}
fn wall() -> Result<u64, LabError> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| error())?
        .as_secs())
}
fn checked(m: &Mandate, generation: &str, now: u64) -> Result<Protocol, LabError> {
    let source = &m.declaration.sender_source_sha256;
    let protocol = Protocol::from_sender(source)?;
    checked_with_source(m, generation, now, source)?;
    Ok(protocol)
}
fn checked_with_source(
    m: &Mandate,
    generation: &str,
    now: u64,
    sender: &str,
) -> Result<(), LabError> {
    let d = &m.declaration;
    ar::validate_declaration(d)?;
    let t = &d.target;
    let (joint_binding, cap) = if sender == hash(Protocol::Ecr.source().as_bytes()) {
        use lab_core::admin_registry_policy::{CORRECTED_DIRECTIVE, CORRECTED_OWNER};
        need(d.owner_id == CORRECTED_OWNER
            && d.implementation_directive.sha256 == CORRECTED_DIRECTIVE
            && d.implementation_directive.size_bytes == 1083)?;
        (CORRECTED_DIRECTIVE, 7_000_000_000)
    } else {
        (JOINT_BINDING, CAP)
    };
    need(
        m.schema_version == 2
            && m.profile == "installed_olmo_oci_publication_mandate_v2"
            && d.schema_version == 2
            && d.profile == PROFILE
            && generation == m.generation
            && t.account_id == ar::ACCOUNT
            && t.region == ar::REGION
            && t.repository == ar::REPOSITORY
            && t.platform == "linux/amd64"
            && t.local_image_id == format!("sha256:{INDEX}")
            && t.manifest_digest == format!("sha256:{MANIFEST}")
            && t.config_digest == format!("sha256:{CONFIG}")
            && t.destination_tag == format!("sha256-{MANIFEST}")
            && d.image_qualification_sha256 == ARCHIVE_SHA
            && d.sender_source_sha256 == sender
            && m.joint_budget_binding_sha256 == joint_binding
            && m.joint_budget_scope == SCOPE
            && m.joint_budget_cap_nano_usd == cap
            && m.valid_from_unix_seconds > 0
            && m.valid_from_unix_seconds <= now
            && now < m.valid_until_unix_seconds
            && m.valid_until_unix_seconds - m.valid_from_unix_seconds <= 86400,
    )?;
    lab_core::validate_digest(&m.source_fence_sha256)?;
    lab_core::validate_id(generation)?;
    lab_core::validate_id(&d.owner_id)?;
    for h in [
        &m.joint_budget_binding_sha256,
        &m.observer_selection_sha256,
        &d.permission_sha256,
        &d.token_principal_sha256,
        &d.token_enrollment_sha256,
        &d.implementation_directive.sha256,
    ] {
        lab_core::validate_digest(h)?;
    }
    need(
        d.implementation_directive.size_bytes > 0
            && d.implementation_directive.size_bytes <= 4 * 1024 * 1024
            && now < d.token_expiry_unix_seconds,
    )
}
fn compare(
    m: &Mandate,
    o: &Observation,
    mandate: &str,
    challenge: &str,
    session: &str,
    start: u64,
    end: u64,
) -> Result<u64, LabError> {
    let d = &m.declaration;
    need(
        o.profile == "owner_supervised_cloudshell_oci_observation_v2"
            && o.mandate_sha256 == mandate
            && o.challenge_sha256 == challenge
            && o.session_sha256 == session
            && o.selection_sha256 == m.observer_selection_sha256
            && o.permission_sha256 == d.permission_sha256
            && o.enrollment_sha256 == d.token_enrollment_sha256
            && o.principal_sha256 == d.token_principal_sha256
            && o.token_expires_unix_seconds == d.token_expiry_unix_seconds
            && o.observed_from_unix_seconds >= start
            && o.observed_from_unix_seconds <= o.observed_until_unix_seconds
            && o.observed_until_unix_seconds <= end
            && end - o.observed_until_unix_seconds <= 300
            && end >= start
            && end - start <= 930
            && o.observed_until_unix_seconds - o.observed_from_unix_seconds <= 120
            && o.iam_expires_unix_seconds > end
            && o.iam_expires_unix_seconds <= m.valid_from_unix_seconds.saturating_add(86400),
    )?;
    lab_core::validate_digest(&o.credential_sha256)?;
    lab_core::validate_digest(&o.originals_sha256)?;
    let expires = m
        .valid_until_unix_seconds
        .min(o.token_expires_unix_seconds)
        .min(o.iam_expires_unix_seconds);
    need(end < expires)?;
    Ok(expires)
}

#[cfg(target_os = "linux")]
fn receive_file(
    stream: &std::os::unix::net::UnixStream,
    mark: u8,
    end: Instant,
) -> Result<File, LabError> {
    use std::{
        mem,
        os::fd::{AsRawFd, FromRawFd, OwnedFd},
    };
    stream
        .set_read_timeout(Some(crate::root_observation::remaining(end)?))
        .map_err(|_| error())?;
    let mut byte = 0u8;
    let mut io = libc::iovec {
        iov_base: (&mut byte as *mut u8).cast(),
        iov_len: 1,
    };
    let mut ancillary = [0usize; 16];
    let mut msg: libc::msghdr = unsafe { mem::zeroed() };
    msg.msg_iov = &mut io;
    msg.msg_iovlen = 1;
    msg.msg_control = ancillary.as_mut_ptr().cast();
    msg.msg_controllen = mem::size_of_val(&ancillary);
    let n = unsafe { libc::recvmsg(stream.as_raw_fd(), &mut msg, libc::MSG_CMSG_CLOEXEC) };
    need(n == 1)?;
    let mut files = Vec::new();
    let mut closed = true;
    unsafe {
        let mut c = libc::CMSG_FIRSTHDR(&msg);
        while !c.is_null() {
            if (*c).cmsg_level == libc::SOL_SOCKET && (*c).cmsg_type == libc::SCM_RIGHTS {
                let bytes = (*c).cmsg_len.saturating_sub(libc::CMSG_LEN(0) as usize);
                let count = bytes / mem::size_of::<i32>();
                closed &= bytes % mem::size_of::<i32>() == 0;
                for i in 0..count {
                    files.push(OwnedFd::from_raw_fd(
                        libc::CMSG_DATA(c).cast::<i32>().add(i).read_unaligned(),
                    ));
                }
            } else {
                closed = false;
            }
            c = libc::CMSG_NXTHDR(&msg, c);
        }
    }
    need(
        byte == mark
            && msg.msg_flags & (libc::MSG_CTRUNC | libc::MSG_TRUNC) == 0
            && closed
            && files.len() == 1,
    )?;
    let file = File::from(files.pop().ok_or_else(error)?);
    let flags = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) };
    need(flags >= 0 && flags & libc::O_ACCMODE == libc::O_RDONLY)?;
    Ok(file)
}
struct ReceivedFile {
    file: File,
    stamp: FileStamp,
}
impl ReceivedFile {
    fn checked(file: File, gid: u32, mode: u32, bytes: u64, links: u64) -> Result<Self, LabError> {
        let st = file.metadata().map_err(|_| error())?;
        need(
            st.is_file()
                && st.uid() == 0
                && st.gid() == gid
                && st.mode() & 0o7777 == mode
                && st.len() == bytes
                && st.nlink() == links
                && st.ino() > 0,
        )?;
        Ok(Self {
            file,
            stamp: FileStamp::from(&st),
        })
    }
    fn check(&self) -> Result<(), LabError> {
        need(self.stamp == FileStamp::from(&self.file.metadata().map_err(|_| error())?))
    }
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Original {
    schema_version: u32,
    profile: String,
    mandate: super::Raw,
    evidence: super::Raw,
    owner_source: super::Raw,
    session_sha256: String,
    challenge_sha256: String,
    start_unix_seconds: u64,
    end_unix_seconds: u64,
    archive_bytes: u64,
    archive_sha256: String,
    issuer_source_sha256: String,
    observer_source_sha256: String,
    document_sha256: String,
    sender_sha256: String,
    sender_source: super::Raw,
    observer_source: super::Raw,
    issuer_source: super::Raw,
    console_source: super::Raw,
}
pub(super) const ORIGINAL: &str = "qualified_olmo_oci_archive_policy_original_v2";
fn enrollment(
    m: &Mandate,
    raw: &[u8],
    protocol: Protocol,
) -> Result<lab_core::reserved_paid::EnrollmentDocument, LabError> {
    use lab_core::reserved_paid as paid;
    let mut template = m.document_template.clone();
    let map = template.as_object_mut().ok_or_else(error)?;
    need(!map.contains_key("cost_policy_sha256"))?;
    map.insert("cost_policy_sha256".into(), hash(raw).into());
    let d: paid::EnrollmentDocument = serde_json::from_value(template).map_err(|_| error())?;
    paid::validate_document(&d)?;
    need(
        d.generation == m.generation
            && d.sender_config_sha256
                == hash(&sender_config_bytes(
                    protocol,
                    &m.declaration.sender_source_sha256,
                )?)
            && d.selection
                == (paid::Selection::AdminRegistry {
                    declaration_sha256: paid::digest(&m.declaration)?,
                })
            && d.account_reference == ar::ACCOUNT
            && d.workspace_id.is_none()
            && d.maximum_reservation_nano_usd.get() > 0
            && d.maximum_reservation_nano_usd.get() <= PUBLICATION_CAP
            && d.aggregate_reservation_nano_usd == d.maximum_reservation_nano_usd
            && d.valid_from_unix_seconds >= m.valid_from_unix_seconds
            && d.valid_until_unix_seconds <= m.valid_until_unix_seconds
            && d.valid_until_unix_seconds <= m.declaration.token_expiry_unix_seconds
            && d.maximum_timeout_seconds <= 3600
            && d.maximum_request_bytes <= 256 * 1024
            && d.maximum_response_bytes
                .is_some_and(|n| (4096..=4 * 1024 * 1024).contains(&n))
            && d.image_read_allowance
                .as_ref()
                .is_none_or(|a| a.maximum_response_bytes <= 4 * 1024 * 1024),
    )?;
    Ok(d)
}
pub(super) fn verify_original(
    raw: &[u8],
    d: &lab_core::reserved_paid::EnrollmentDocument,
    owner: Option<&str>,
) -> Result<(), LabError> {
    let o: Original = decode(raw, super::ORIGINAL_MAX)?;
    need(
        o.schema_version == 2
            && o.profile == ORIGINAL
            && o.archive_bytes == SIZE
            && o.archive_sha256 == ARCHIVE_SHA,
    )?;
    let policy = o.mandate.bytes(65536)?;
    let m: Mandate = decode(&policy, 65536)?;
    let sender = hash(&o.sender_source.bytes(256 * 1024)?);
    need(
        hash(&o.observer_source.bytes(256 * 1024)?) == o.observer_source_sha256
            && hash(&o.issuer_source.bytes(256 * 1024)?) == o.issuer_source_sha256
            && sender == o.sender_sha256,
    )?;
    checked_with_source(&m, &d.generation, o.end_unix_seconds, &sender)?;
    let e: Observation = decode(&o.evidence.bytes(256 * 1024)?, 256 * 1024)?;
    verify_console(&e, &hash(&o.console_source.bytes(65536)?))?;
    for h in [
        &o.session_sha256,
        &o.challenge_sha256,
        &o.issuer_source_sha256,
        &o.observer_source_sha256,
        &m.source_fence_sha256,
    ] {
        lab_core::validate_digest(h)?;
    }
    let protocol = retained_protocol(&sender, &d.sender_config_sha256)?;
    need(
        o.sender_sha256 == m.declaration.sender_source_sha256
            && o.document_sha256 == lab_core::reserved_paid::digest(d)?
            && enrollment(&m, &policy, protocol)? == *d,
    )?;
    let expires = compare(
        &m,
        &e,
        &o.mandate.sha256,
        &o.challenge_sha256,
        &o.session_sha256,
        o.start_unix_seconds,
        o.end_unix_seconds,
    )?;
    need(
        d.valid_until_unix_seconds <= expires && owner.is_none_or(|s| s == o.owner_source.sha256),
    )?;
    let source = o.owner_source.bytes(768 * 1024)?;
    let id = crate::admin_registry_source::verify_retained_original(&source, &d.generation)?;
    need(id.generation == d.generation)
}
fn verify_console(e: &Observation, console_source: &str) -> Result<(), LabError> {
    use serde_json::{json, Value};
    let raw = e.console_original.bytes(128 * 1024)?;
    let b: Value = decode(&raw, 128 * 1024)?;
    let ri = e.originals_index.bytes(32768)?;
    let index: Value = decode(&ri, 32768)?;
    let c = &b["challenge"];
    need(
        hash(&ri) == e.originals_sha256
            && b["profile"] == "supervised_cloudshell_olmo_oci_aws_reads_v2"
            && c["profile"] == "olmo_oci_console_challenge_v2"
            && c["challenge_sha256"] == e.challenge_sha256
            && c["session_sha256"] == e.session_sha256
            && c["mandate_sha256"] == e.mandate_sha256
            && c["permission_sha256"] == e.permission_sha256
            && c["cloudshell_source_sha256"] == console_source
            && c["scope"]
                == json!([
                    ar::ACCOUNT,
                    ar::REGION,
                    "research-lab-deployer",
                    "ResearchLabAlphaEcr",
                    ar::REPOSITORY
                ])
            && b["observed_from_unix_seconds"].as_u64() == Some(e.observed_from_unix_seconds)
            && b["observed_until_unix_seconds"].as_u64() == Some(e.observed_until_unix_seconds)
            && index["profile"] == "owner_supervised_cloudshell_oci_originals_v2"
            && index["cloudshell_receipt_sha256"] == hash(&raw)
            && index["challenge_sha256"] == hash(&record(c)?),
    )?;
    let issued = c["issued_unix_seconds"].as_u64().ok_or_else(error)?;
    let expires = c["expires_unix_seconds"].as_u64().ok_or_else(error)?;
    need(
        issued <= e.observed_from_unix_seconds
            && e.observed_until_unix_seconds < expires
            && expires <= issued.saturating_add(900),
    )?;
    let rows = b["records"].as_array().ok_or_else(error)?;
    let calls = [
        ("sts", "GetCallerIdentity", json!({})),
        (
            "iam",
            "GetUser",
            json!({"UserName":"research-lab-deployer"}),
        ),
        (
            "iam",
            "GetUserPolicy",
            json!({"UserName":"research-lab-deployer","PolicyName":"ResearchLabAlphaEcr"}),
        ),
        (
            "ecr",
            "DescribeRepositories",
            json!({"registryId":ar::ACCOUNT,"repositoryNames":[ar::REPOSITORY]}),
        ),
    ];
    need(rows.len() == calls.len())?;
    for (r, (service, op, req)) in rows.iter().zip(calls) {
        let meta = &r["response"]["ResponseMetadata"];
        need(
            r["service"] == service
                && r["operation"] == op
                && r["request"] == req
                && meta["HTTPStatusCode"] == 200
                && meta["RetryAttempts"] == 0
                && meta["RequestId"]
                    .as_str()
                    .is_some_and(|s| !s.is_empty() && s.len() <= 256),
        )?;
    }
    let user = &rows[1]["response"]["User"];
    let principal = record(
        &json!({"schema_version":1,"profile":"administrative_ecr_principal_v1","account_id":ar::ACCOUNT,
        "principal_arn":user["Arn"],"principal_user_id":user["UserId"],"region":ar::REGION,
        "registry_domain":"005535963664.dkr.ecr.us-east-2.amazonaws.com","repository":ar::REPOSITORY}),
    )?;
    let p = &rows[2]["response"];
    let repos = rows[3]["response"]["repositories"]
        .as_array()
        .ok_or_else(error)?;
    need(
        rows[0]["response"]["Account"] == ar::ACCOUNT
            && user["Arn"] == "arn:aws:iam::005535963664:user/research-lab-deployer"
            && user["UserName"] == "research-lab-deployer"
            && user.get("PermissionsBoundary").is_none()
            && hash(&principal) == e.principal_sha256
            && p["UserName"] == "research-lab-deployer"
            && p["PolicyName"] == "ResearchLabAlphaEcr"
            && hash(&record(&p["PolicyDocument"])?) == e.permission_sha256
            && repos.len() == 1
            && repos[0]["registryId"] == ar::ACCOUNT
            && repos[0]["repositoryName"] == ar::REPOSITORY
            && repos[0]["repositoryArn"]
                == "arn:aws:ecr:us-east-2:005535963664:repository/research-lab-alpha-worker",
    )
}

/// Historical start comparison only. Live dispatch additionally requires the
/// original received descriptors, fresh lease and one committed native start.
pub fn verify_oci_start_bindings(
    raw: &[u8],
    d: &lab_core::reserved_paid::EnrollmentDocument,
    selection: &str,
    credential: &str,
    expires: u64,
) -> Result<(), LabError> {
    verify_original(raw, d, None)?;
    let o: Original = decode(raw, super::ORIGINAL_MAX)?;
    let m: Mandate = decode(&o.mandate.bytes(65536)?, 65536)?;
    let e: Observation = decode(&o.evidence.bytes(256 * 1024)?, 256 * 1024)?;
    let approval = compare(
        &m,
        &e,
        &o.mandate.sha256,
        &o.challenge_sha256,
        &o.session_sha256,
        o.start_unix_seconds,
        o.end_unix_seconds,
    )?;
    need(
        selection == o.mandate.sha256
            && credential == e.credential_sha256
            && expires > o.end_unix_seconds
            && expires <= approval.min(d.valid_until_unix_seconds),
    )
}

/// Process-local, not Clone/serde. The owner must independently consume one original
/// shared reservation and issue a single release under its canonical writer.
pub struct QualifiedOciPublication {
    view: OciPublicationView,
    runtime: Arc<AdministrativeRuntime>,
    archive: ReceivedFile,
    credential: ReceivedFile,
    issuer: Held,
    console: Held,
    document: lab_core::reserved_paid::EnrollmentDocument,
    source_fence: String,
    origin: lab_core::remote::ObjectRef,
    mandate: Held,
    sender: Held,
    observer: Held,
    observed_wall: u64,
    deadline: Instant,
}
impl QualifiedOciPublication {
    pub fn enrollment_document(&self) -> &lab_core::reserved_paid::EnrollmentDocument {
        &self.document
    }
    pub fn view(&self) -> &OciPublicationView {
        &self.view
    }
    pub fn check_current(&self) -> Result<(), LabError> {
        self.runtime.check_held()?;
        self.mandate.check()?;
        self.archive.check()?;
        self.credential.check()?;
        self.issuer.check()?;
        self.console.check()?;
        self.sender.check()?;
        self.observer.check()?;
        let now = wall()?;
        need(
            self.observed_wall <= now
                && now < self.view.expires_unix_seconds
                && Instant::now() < self.deadline,
        )
    }
    /// Holds the very same read-only file description as the original measurement.
    /// The publisher independently hashes the passed fd before accepting a release.
    pub fn archive_descriptor(&self) -> Result<File, LabError> {
        self.check_current()?;
        self.archive.file.try_clone().map_err(|_| error())
    }
    pub fn credential_descriptor(&self) -> Result<File, LabError> {
        self.check_current()?;
        self.credential.file.try_clone().map_err(|_| error())
    }
    pub fn enrollment_policy(self: &Arc<Self>) -> Result<super::QualifiedRegistryPolicy, LabError> {
        self.check_current()?;
        Ok(super::QualifiedRegistryPolicy {
            document: self.document.clone(),
            declaration: self.view.declaration.clone(),
            origin: self.origin.clone(),
            deadline: self.deadline,
            owner_source_sha256: self.view.owner_source_sha256.clone(),
            source_fence_sha256: self.source_fence.clone(),
            lease: super::RegistryPolicyLease {
                kind: super::RegistryPolicyLeaseKind::Oci(self.clone()),
            },
        })
    }
    pub fn inspect_selected(context: RegistryPolicyContext) -> Result<Self, LabError> {
        #[cfg(not(target_os = "linux"))]
        {
            let _ = context;
            Err(error())
        }
        #[cfg(target_os = "linux")]
        {
            Self::linux_capture(context)
        }
    }
    #[cfg(target_os = "linux")]
    fn linux_capture(context: RegistryPolicyContext) -> Result<Self, LabError> {
        use crate::{retired_source_checker::FileIdentity, root_observation as io};
        use std::os::unix::fs::FileTypeExt;
        context.runtime.check_held()?;
        io::client_identity(11001, 11001)?;
        let mandate = Held::open(MANDATE, 0, 0o444, 64 * 1024)?;
        let raw = mandate.small()?;
        let m: Mandate = decode(&raw, 64 * 1024)?;
        let protocol = checked(&m, &context.generation, wall()?)?;
        let sender = Held::open(installed_sender(protocol), 0, 0o444, 256 * 1024)?;
        let sender_source = protocol.source().as_bytes();
        let observer = Held::open(OBSERVER, 0, 0o444, 256 * 1024)?;
        need(sender.small()? == sender_source && observer.small()? == SOURCE)?;
        let issuer = Held::open(ISSUER, 0, 0o444, 256 * 1024)?;
        need(issuer.small()? == ISSUER_SOURCE)?;
        let console = Held::open(CONSOLE, 0, 0o444, 65536)?;
        need(console.small()? == CONSOLE_SOURCE)?;
        let owner_source = context.runtime.retained_original()?;
        let archive_id = hash(&owner_source);
        let document = enrollment(&m, &raw, protocol)?;
        let session = context.runtime.session_sha256().to_owned();
        let path = Path::new(SOCKET);
        let dir = path.parent().ok_or_else(error)?;
        let identity = |p: &Path| -> Result<FileIdentity, LabError> {
            let m = fs::symlink_metadata(p).map_err(|_| error())?;
            need(if p == dir {
                m.is_dir()
            } else {
                m.file_type().is_socket()
            })?;
            Ok(FileIdentity {
                device: m.dev(),
                inode: m.ino(),
            })
        };
        let a = identity(path)?;
        let b = identity(dir)?;
        io::socket_identity(path, &a, &b, 11001)?;
        let challenge = io::nonce()?;
        let mandate_hash = hash(&raw);
        let req = record(
            &serde_json::json!({"profile":"root_olmo_oci_eligibility_request_v2",
            "challenge_sha256":challenge,"session_sha256":session,"mandate_sha256":mandate_hash}),
        )?;
        let end = Instant::now() + Duration::from_secs(300);
        let mut stream = io::connect(path, end)?;
        let (pid, _, _) = io::root_peer(&stream)?;
        let pid_path = format!("/proc/{pid}/cmdline");
        let argv = [
            b"/usr/bin/python3.12".as_slice(),
            b"-I",
            b"-S",
            b"-B",
            OBSERVER.as_bytes(),
            b"",
        ]
        .join(&0);
        let check_peer = || -> Result<(), LabError> {
            need(io::root_peer(&stream)?.0 == pid)?;
            let mut cmd = vec![];
            File::open(&pid_path)
                .map_err(|_| error())?
                .take(4097)
                .read_to_end(&mut cmd)
                .map_err(|_| error())?;
            need(cmd == argv)?;
            io::socket_identity(path, &a, &b, 11001)
        };
        check_peer()?;
        use std::io::{Seek, Write};
        use std::os::fd::AsRawFd;
        stream.set_nonblocking(false).map_err(|_| error())?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| error())?;
        stream
            .write_all(&(req.len() as u32).to_be_bytes())
            .and_then(|_| stream.write_all(&req))
            .map_err(|_| error())?;
        let mut archive =
            ReceivedFile::checked(receive_file(&stream, b'A', end)?, 0, 0o444, SIZE, 1)?;
        measure(&archive.file, SIZE, ARCHIVE_SHA)?;
        archive.check()?;
        archive.file.rewind().map_err(|_| error())?;
        let start = wall()?;
        let end = Instant::now() + Duration::from_secs(930);
        stream.write_all(b"H").map_err(|_| error())?;
        stream
            .set_read_timeout(Some(io::remaining(end)?))
            .map_err(|_| error())?;
        let mut pref = [0u8; 4];
        stream.read_exact(&mut pref).map_err(|_| error())?;
        let count = u32::from_be_bytes(pref) as usize;
        need((1..=256 * 1024).contains(&count))?;
        let mut raw_obs = vec![0u8; count];
        stream
            .set_read_timeout(Some(io::remaining(end)?))
            .map_err(|_| error())?;
        stream.read_exact(&mut raw_obs).map_err(|_| error())?;
        let o: Observation = decode(&raw_obs, 256 * 1024)?;
        let f = receive_file(&stream, b'K', end)?;
        let length = f.metadata().map_err(|_| error())?.len();
        need((16..=16384).contains(&length))?;
        let required =
            libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_WRITE | libc::F_SEAL_SEAL;
        need(unsafe { libc::fcntl(f.as_raw_fd(), libc::F_GET_SEALS) } == required)?;
        let credential = ReceivedFile::checked(f, 0, 0o400, length, 0)?;
        let mut tail = [0u8; 1];
        stream
            .set_read_timeout(Some(io::remaining(end)?))
            .map_err(|_| error())?;
        need(
            stream.read(&mut tail).map_err(|_| error())? == 0 && io::root_peer(&stream)?.0 == pid,
        )?;
        let now = wall()?;
        checked(&m, &context.generation, now)?;
        let expires = compare(&m, &o, &mandate_hash, &challenge, &session, start, now)?;
        need(
            document.valid_from_unix_seconds <= now
                && now < document.valid_until_unix_seconds
                && document.valid_until_unix_seconds <= expires,
        )?;
        let original = Original {
            schema_version: 2,
            profile: ORIGINAL.into(),
            mandate: super::Raw::new(&raw),
            evidence: super::Raw::new(&raw_obs),
            owner_source: super::Raw::new(&owner_source),
            session_sha256: session.clone(),
            challenge_sha256: challenge.clone(),
            start_unix_seconds: start,
            end_unix_seconds: now,
            archive_bytes: SIZE,
            archive_sha256: ARCHIVE_SHA.into(),
            issuer_source_sha256: hash(ISSUER_SOURCE),
            observer_source_sha256: hash(SOURCE),
            sender_sha256: hash(sender_source),
            sender_source: super::Raw::new(sender_source),
            observer_source: super::Raw::new(SOURCE),
            issuer_source: super::Raw::new(ISSUER_SOURCE),
            console_source: super::Raw::new(CONSOLE_SOURCE),
            document_sha256: lab_core::reserved_paid::digest(&document)?,
        };
        let original = record(&original)?;
        verify_original(&original, &document, Some(&archive_id))?;
        let stored = context.archives.put(&original).map_err(crate::storage)?;
        let origin = lab_core::remote::ObjectRef {
            sha256: stored.sha256,
            size_bytes: stored.bytes,
        };
        let view = OciPublicationView {
            generation: context.generation,
            session_sha256: session,
            owner_source_sha256: archive_id,
            mandate_sha256: mandate_hash,
            declaration: m.declaration,
            archive_sha256: ARCHIVE_SHA.into(),
            archive_bytes: SIZE,
            transport_profile: protocol.profile().into(),
            joint_budget_binding_sha256: m.joint_budget_binding_sha256,
            joint_budget_cap_nano_usd: m.joint_budget_cap_nano_usd,
            publication_maximum_reservation_nano_usd: document.maximum_reservation_nano_usd.get(),
            joint_budget_scope: SCOPE.into(),
            credential_sha256: o.credential_sha256,
            observer_originals_sha256: o.originals_sha256,
            observed_from_unix_seconds: o.observed_from_unix_seconds,
            observed_until_unix_seconds: o.observed_until_unix_seconds,
            expires_unix_seconds: expires.min(document.valid_until_unix_seconds),
        };
        let lease_end = expires.min(document.valid_until_unix_seconds);
        let q = Self {
            view,
            runtime: context.runtime,
            issuer,
            console,
            credential,
            document,
            origin,
            source_fence: m.source_fence_sha256,
            archive,
            mandate,
            sender,
            observer,
            observed_wall: now,
            deadline: Instant::now() + Duration::from_secs((lease_end - now).min(3600)),
        };
        q.check_current()?;
        context.archives.put(&raw_obs).map_err(crate::storage)?;
        q.check_current()?;
        Ok(q)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn h(n: u8) -> String {
        format!("{n:02x}").repeat(32)
    }
    fn mandate() -> Mandate {
        Mandate {
            schema_version: 2,
            profile: "installed_olmo_oci_publication_mandate_v2".into(),
            generation: "approved-generation".into(),
            source_fence_sha256: h(16),
            document_template: serde_json::json!({}),
            declaration: ar::Declaration {
                schema_version: 2,
                profile: PROFILE.into(),
                owner_id: "owner".into(),
                implementation_directive: lab_core::remote::ObjectRef {
                    sha256: h(3),
                    size_bytes: 72,
                },
                target: ar::Target {
                    account_id: ar::ACCOUNT.into(),
                    region: ar::REGION.into(),
                    repository: ar::REPOSITORY.into(),
                    platform: "linux/amd64".into(),
                    local_image_id: format!("sha256:{INDEX}"),
                    manifest_digest: format!("sha256:{MANIFEST}"),
                    config_digest: format!("sha256:{CONFIG}"),
                    destination_tag: format!("sha256-{MANIFEST}"),
                },
                image_qualification_sha256: ARCHIVE_SHA.into(),
                sender_source_sha256: hash(Protocol::Legacy.source().as_bytes()),
                permission_sha256: h(4),
                token_enrollment_sha256: h(5),
                token_principal_sha256: h(6),
                token_expiry_unix_seconds: 3900,
            },
            joint_budget_scope: SCOPE.into(),
            joint_budget_cap_nano_usd: CAP,
            joint_budget_binding_sha256: JOINT_BINDING.into(),
            valid_from_unix_seconds: 50,
            valid_until_unix_seconds: 3700,
            observer_selection_sha256: h(8),
        }
    }
    fn observation() -> Observation {
        Observation {
            profile: "owner_supervised_cloudshell_oci_observation_v2".into(),
            challenge_sha256: h(9),
            mandate_sha256: h(10),
            session_sha256: h(11),
            selection_sha256: h(8),
            permission_sha256: h(4),
            principal_sha256: h(6),
            enrollment_sha256: h(5),
            credential_sha256: h(12),
            originals_sha256: h(13),
            console_original: super::super::Raw::new(b"{}"),
            originals_index: super::super::Raw::new(b"{}"),
            token_expires_unix_seconds: 3900,
            iam_expires_unix_seconds: 3350,
            observed_from_unix_seconds: 101,
            observed_until_unix_seconds: 105,
        }
    }
    #[test]
    fn declaration_source_selects_one_fixed_sender_and_keeps_the_legacy_default() {
        let legacy = hash(Protocol::Legacy.source().as_bytes());
        let successor = hash(Protocol::Ecr.source().as_bytes());
        let historical_config = "6248b3925185f857b235fcab0bd8e3c63a9f08e6337cfb400c2ce6485c23e3a7";
        assert_eq!(oci_sender_config_sha256().unwrap(), historical_config);
        assert_eq!(
            oci_sender_config_sha256_for(&legacy).unwrap(),
            historical_config
        );
        assert_eq!(
            installed_sender(Protocol::Legacy),
            "/opt/research-lab-olmo-oci-v2/olmo_oci_publication.py"
        );
        assert_eq!(
            installed_sender(Protocol::Ecr),
            "/opt/research-lab-olmo-oci-v2/olmo_oci_publication_v2.py"
        );

        let mut expected: serde_json::Value =
            serde_json::from_slice(&oci_sender_config_bytes().unwrap()).unwrap();
        assert_eq!(
            expected["transport_profile"],
            "olmo-oci-registry-publication/1"
        );
        assert_eq!(expected["publisher_sha256"], legacy);
        expected["transport_profile"] = "olmo-oci-registry-publication/2".into();
        expected["publisher_sha256"] = successor.clone().into();
        assert_eq!(
            oci_sender_config_sha256_for(&successor).unwrap(),
            hash(&record(&expected).unwrap())
        );
        assert_eq!(
            retained_protocol(&successor, &hash(&record(&expected).unwrap())).unwrap(),
            Protocol::Ecr
        );
        let crossed_config = hash(&sender_config_bytes(Protocol::Legacy, &successor).unwrap());
        assert!(retained_protocol(&successor, &crossed_config).is_err());
        let archived_source = hash(b"historical sender bytes");
        let archived_config =
            hash(&sender_config_bytes(Protocol::Legacy, &archived_source).unwrap());
        assert_eq!(
            retained_protocol(&archived_source, &archived_config).unwrap(),
            Protocol::Legacy
        );
        let unrecognized_config =
            hash(&sender_config_bytes(Protocol::Ecr, &archived_source).unwrap());
        assert!(retained_protocol(&archived_source, &unrecognized_config).is_err());
        assert!(oci_sender_config_sha256_for(&archived_source).is_err());
        for unknown in [
            h(1),
            successor.to_uppercase(),
            Protocol::Ecr.profile().to_owned(),
        ] {
            assert!(oci_sender_config_sha256_for(&unknown).is_err());
        }
        let mut m = mandate();
        let previous = hash(&record(&m).unwrap());
        let mut old_observation = observation();
        old_observation.mandate_sha256 = previous;
        m.declaration.sender_source_sha256 = successor;
        assert!(checked(&m, &m.generation, 100).is_err());
        use lab_core::admin_registry_policy::{CORRECTED_DIRECTIVE, CORRECTED_OWNER};
        m.declaration.owner_id = CORRECTED_OWNER.into();
        m.declaration.implementation_directive.sha256 = CORRECTED_DIRECTIVE.into();
        m.declaration.implementation_directive.size_bytes = 1083;
        m.joint_budget_binding_sha256 = CORRECTED_DIRECTIVE.into();
        m.joint_budget_cap_nano_usd = 7_000_000_000;
        assert_eq!(checked(&m, &m.generation, 100).unwrap(), Protocol::Ecr);
        assert!(compare(
            &m,
            &old_observation,
            &hash(&record(&m).unwrap()),
            &h(9),
            &h(11),
            100,
            106
        )
        .is_err());
    }
    #[test]
    fn exact_archive_comparison_streams_and_requires_eof() {
        let raw = vec![137u8; 1024 * 1024 + 237];
        let dig = hash(&raw);
        measure(raw.as_slice(), raw.len() as u64, &dig).unwrap();
        assert!(measure(&raw[..raw.len() - 1], raw.len() as u64, &dig).is_err());
        assert!(measure(raw.as_slice(), raw.len() as u64 - 1, &dig).is_err());
        let mut changed = raw.clone();
        changed[1024 * 1024] = 0;
        assert!(measure(changed.as_slice(), raw.len() as u64, &dig).is_err());
    }
    #[test]
    fn fixed_target_mandate_never_adopts_docker_target_or_new_regional_budget() {
        let m = mandate();
        checked(&m, &m.generation, 100).unwrap();
        for fault in 0..12 {
            let mut m = mandate();
            match fault {
                0 => {
                    m.declaration.target.local_image_id =
                        m.declaration.target.manifest_digest.clone()
                }
                1 => m.declaration.target.destination_tag = "latest".into(),
                2 => m.declaration.target.region = "us-east-1".into(),
                3 => m.declaration.image_qualification_sha256 = h(1),
                4 => m.joint_budget_cap_nano_usd = CAP + 1,
                5 => m.joint_budget_scope = "one independent publication allowance".into(),
                6 => m.valid_from_unix_seconds = 101,
                7 => m.valid_until_unix_seconds = 100,
                8 => m.valid_until_unix_seconds = 100000,
                9 => m.declaration.sender_source_sha256 = h(0),
                10 => m.declaration.schema_version = 1,
                _ => m.declaration.target.config_digest = format!("sha256:{MANIFEST}"),
            }
            assert!(checked(&m, &m.generation, 100).is_err(), "fault {fault}");
        }
    }
    #[test]
    fn template_suballocation_is_nonrecursive_and_jointly_bounded() {
        use lab_accounting::{Money, Total};
        use lab_core::reserved_paid as paid;
        let mut m = mandate();
        let d = paid::EnrollmentDocument {
            schema_version: 1,
            profile: paid::PROFILE.into(),
            generation: m.generation.clone(),
            handoff_id: h(1),
            activation_id: h(2),
            activation_current_version: 1,
            budget_id: "alpha".into(),
            released_authority_nano_usd: Money::new(10_000_000_000).unwrap(),
            retained_spent_floor_nano_usd: Total::try_from("0".to_owned()).unwrap(),
            retained_hold_floor_nano_usd: Total::try_from("0".to_owned()).unwrap(),
            exposure_mapping_sha256: h(3),
            source_inventory_sha256: h(4),
            account_reference: ar::ACCOUNT.into(),
            workspace_id: None,
            sender_config_sha256: oci_sender_config_sha256().unwrap(),
            cost_policy_sha256: h(5),
            selection: paid::Selection::AdminRegistry {
                declaration_sha256: paid::digest(&m.declaration).unwrap(),
            },
            maximum_reservation_nano_usd: Money::new(PUBLICATION_CAP).unwrap(),
            aggregate_reservation_nano_usd: Money::new(PUBLICATION_CAP).unwrap(),
            maximum_timeout_seconds: 600,
            maximum_request_bytes: 4096,
            maximum_response_bytes: Some(4096),
            image_read_allowance: None,
            fable_window: None,
            kimi_window: None,
            valid_from_unix_seconds: 100,
            valid_until_unix_seconds: 3300,
        };
        m.document_template = serde_json::to_value(&d).unwrap();
        m.document_template
            .as_object_mut()
            .unwrap()
            .remove("cost_policy_sha256");
        let valid = m.document_template.clone();
        let raw = record(&m).unwrap();
        assert_eq!(
            enrollment(&m, &raw, Protocol::Legacy)
                .unwrap()
                .cost_policy_sha256,
            hash(&raw)
        );
        let mut successor = mandate();
        successor.document_template = valid.clone();
        successor.declaration.sender_source_sha256 = hash(Protocol::Ecr.source().as_bytes());
        successor.document_template["selection"]["declaration_sha256"] =
            paid::digest(&successor.declaration).unwrap().into();
        assert!(enrollment(&successor, &record(&successor).unwrap(), Protocol::Ecr).is_err());
        successor.document_template["sender_config_sha256"] =
            oci_sender_config_sha256_for(&successor.declaration.sender_source_sha256)
                .unwrap()
                .into();
        let selected = record(&successor).unwrap();
        assert_eq!(
            enrollment(&successor, &selected, Protocol::Ecr)
                .unwrap()
                .cost_policy_sha256,
            hash(&selected)
        );
        assert!(enrollment(&successor, &selected, Protocol::Legacy).is_err());
        for fault in 0..4 {
            m.document_template = valid.clone();
            match fault {
                0 => {
                    m.document_template["maximum_reservation_nano_usd"] =
                        serde_json::to_value(Money::new(PUBLICATION_CAP + 1).unwrap()).unwrap();
                    m.document_template["aggregate_reservation_nano_usd"] =
                        m.document_template["maximum_reservation_nano_usd"].clone();
                }
                1 => m.document_template["cost_policy_sha256"] = h(6).into(),
                2 => m.document_template["sender_config_sha256"] = h(7).into(),
                _ => {
                    m.document_template["aggregate_reservation_nano_usd"] =
                        serde_json::to_value(Money::new(CAP as i64).unwrap()).unwrap()
                }
            }
            assert!(enrollment(&m, &record(&m).unwrap(), Protocol::Legacy).is_err());
        }
    }
    #[test]
    fn authenticated_evidence_must_match_scope_issuer_and_fresh_window() {
        let m = mandate();
        let check = |o: &Observation| compare(&m, o, &h(10), &h(9), &h(11), 100, 106);
        assert_eq!(check(&observation()).unwrap(), 3350);
        for fault in 0..13 {
            let mut o = observation();
            match fault {
                0 => o.challenge_sha256 = h(2),
                1 => o.mandate_sha256 = h(2),
                2 => o.session_sha256 = h(2),
                3 => o.selection_sha256 = h(2),
                4 => o.enrollment_sha256 = h(2),
                5 => o.principal_sha256 = h(2),
                6 => o.token_expires_unix_seconds = 3899,
                7 => o.iam_expires_unix_seconds = 999999,
                8 => o.iam_expires_unix_seconds = 106,
                9 => o.observed_from_unix_seconds = 99,
                10 => o.observed_until_unix_seconds = 107,
                11 => o.permission_sha256 = h(2),
                _ => o.credential_sha256 = "invalid".into(),
            }
            assert!(check(&o).is_err(), "fault {fault}");
        }
    }
}
