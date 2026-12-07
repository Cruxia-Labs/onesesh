//! Fixed Linux Unix-IPC transport for an already-consumed remote send permit.
//!
//! This is not provider provenance, dispatch admission, worker permission or a
//! production enrollment. The private journal preserves exact wire originals;
//! even a sidecar response labelled `accepted` remains an unknown, unqualified
//! remote observation. There is no public send method or serialized permit.
use crate::remote::{EmbeddingReport, RemoteAdapterBinding, RemoteInvocation};
use crate::storage;
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::ArtifactStore;
use lab_core::{remote as core, LabError};
use serde::{Deserialize, Serialize};
use std::path::{Component, Path, PathBuf};
use std::time::Instant;

#[cfg(all(test, target_os = "linux"))]
#[path = "modal_sidecar_tests.rs"]
mod tests;

const REQUEST_PROFILE: &str = "rust_modal_send_ipc_v1";
const RESPONSE_PROFILE: &str = "rust_modal_send_result_ipc_v1";
const ORIGINAL_PROFILE: &str = "rust_modal_sidecar_original_v1";
const MAX_FRAME: usize = 3 * 1024 * 1024;
// One additional byte detects a trailing frame without unbounded draining.
const MAX_RECORDED_WIRE: usize = MAX_FRAME + 5;
const RECEIVE_GRACE_NS: u64 = 2_000_000_000;
const MAX_LEASE_NS: u64 = 30_000_000_000;
const REASONS: &[&str] = &[
    "single_input_acknowledged",
    "rpc_exception",
    "rpc_cancelled",
    "response_type_mismatch",
    "response_size_exceeded",
    "response_size_changed",
    "ack_binding_incomplete",
    "ack_retry_policy_unqualified",
    "lease_expired",
    "duplicate_consumption",
    "sidecar_capacity",
    "sidecar_rpc_failure",
];

/// Trusted embedding configuration, not an uploaded JSON or daemon enrollment.
/// Production release/credential/namespace qualification remains separate.
pub struct FixedUnixSidecar {
    adapter: RemoteAdapterBinding,
    path: PathBuf,
    peer: Peer,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Peer {
    pub(crate) pid: i32,
    pub(crate) uid: u32,
    pub(crate) gid: u32,
}

impl FixedUnixSidecar {
    pub fn unqualified_fixed(
        instrument: &core::Instrument,
        path: &Path,
        sidecar_pid: i32,
        sidecar_uid: u32,
        sidecar_gid: u32,
    ) -> Result<Self, LabError> {
        if !cfg!(target_os = "linux") {
            return Err(invalid("Modal sidecar requires Linux peer credentials"));
        }
        use std::os::unix::ffi::OsStrExt;
        let bytes = path.as_os_str().as_bytes();
        if !path.is_absolute()
            || bytes.is_empty()
            || bytes.len() >= 100
            || bytes.contains(&0)
            || path
                .components()
                .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
            || sidecar_pid <= 0
            || sidecar_uid >= 1 << 31
            || sidecar_gid >= 1 << 31
            || !prefixed_id(&instrument.target.function_id, "fu-")
        {
            return Err(invalid("invalid fixed Modal sidecar configuration"));
        }
        Ok(Self {
            adapter: RemoteAdapterBinding::unqualified_embedding(instrument)?,
            path: path.to_owned(),
            peer: Peer {
                pid: sidecar_pid,
                uid: sidecar_uid,
                gid: sidecar_gid,
            },
        })
    }

    pub(crate) fn check(&self, instrument: &core::Instrument) -> Result<(), LabError> {
        self.adapter.check(instrument)
    }

    /// Called only by the owning process-local permit. No callers can submit
    /// arbitrary bytes to this transport through an owner command or receipt.
    pub(crate) fn exchange(
        &self,
        invocation: &RemoteInvocation,
        deadline: Instant,
        private: &ArtifactStore,
    ) -> Result<EmbeddingReport, LabError> {
        self.check(&invocation.instrument)?;
        #[cfg(target_os = "linux")]
        {
            exchange_linux(self, invocation, deadline, private)
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (invocation, deadline, private);
            Err(invalid("Modal sidecar requires Linux peer credentials"))
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireRequest {
    schema_version: u32,
    profile: String,
    exchange_nonce: String,
    authority_generation: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    attempt_id: String,
    worker_id: String,
    deadline_monotonic_ns: u64,
    prepared_request_base64: String,
    invocation_base64: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireResponse {
    schema_version: u32,
    profile: String,
    exchange_nonce: String,
    request_sha256: String,
    state: String,
    reason: String,
    call_id: Option<String>,
    input_id: Option<String>,
    raw_ack_base64: Option<String>,
    raw_ack_sha256: Option<String>,
    raw_ack_size: Option<u64>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub(crate) enum IoOutcome {
    ConnectFailed,
    PeerRefused,
    WriteIncomplete,
    ResponseIncomplete,
    FrameOversized,
    ResponseTrailing,
    ResponseUnterminated,
    ResponseComplete,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Original {
    schema_version: u32,
    profile: String,
    wire_request: core::ObjectRef,
    /// Every byte read, bounded by MAX_FRAME+5. Incomplete/trailing outcomes
    /// explicitly describe a prefix rather than claiming a complete stream.
    wire_response: core::ObjectRef,
    raw_ack: Option<core::ObjectRef>,
    expected_peer: Peer,
    observed_peer: Option<Peer>,
    request_bytes_written: u64,
    io_outcome: IoOutcome,
    observed_monotonic_ns: u64,
    diagnostic_code: String,
    /// Always unknown: the JSON state cannot establish provider provenance.
    external_outcome: String,
}

fn invalid(message: &str) -> LabError {
    LabError::Invalid(message.into())
}
fn prefixed_id(value: &str, prefix: &str) -> bool {
    value.strip_prefix(prefix).is_some_and(|v| {
        !v.is_empty()
            && v.len() <= 120
            && v.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}
fn retain(private: &ArtifactStore, bytes: &[u8]) -> Result<core::ObjectRef, LabError> {
    let r = private.put(bytes).map_err(storage)?;
    Ok(core::ObjectRef {
        sha256: r.sha256,
        size_bytes: r.bytes,
    })
}
fn read_original(
    private: &ArtifactStore,
    reference: &core::ObjectRef,
    maximum: usize,
) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&reference.sha256)?;
    if reference.size_bytes > maximum as u64 {
        return Err(invalid("sidecar private original exceeds its bound"));
    }
    let raw = private.read(&reference.sha256).map_err(storage)?;
    if raw.len() as u64 != reference.size_bytes || sagrada_lab::sha256(&raw) != reference.sha256 {
        return Err(invalid("sidecar private original differs"));
    }
    Ok(raw)
}
fn unbase64(value: &str, maximum: usize, allow_empty: bool) -> Result<Vec<u8>, LabError> {
    if value.len() > 4 * ((maximum + 2) / 3) {
        return Err(invalid("sidecar base64 exceeds its bound"));
    }
    let bytes = STANDARD
        .decode(value)
        .map_err(|_| invalid("invalid sidecar base64"))?;
    if bytes.len() > maximum
        || (!allow_empty && bytes.is_empty())
        || STANDARD.encode(&bytes) != value
    {
        return Err(invalid("noncanonical or oversized sidecar base64"));
    }
    Ok(bytes)
}

fn validate_request(
    raw: &[u8],
    binding: &core::ObservationBinding,
    instrument: &core::Instrument,
) -> Result<WireRequest, LabError> {
    if raw.is_empty() || raw.len() > MAX_FRAME {
        return Err(invalid("sidecar request byte bound"));
    }
    // Derived structs reject duplicate known fields and unknown fields. Every
    // numeric field is integral and the schema is flat; no permissive Value
    // roundtrip can discard a duplicate before this parser sees it.
    let request: WireRequest =
        serde_json::from_slice(raw).map_err(|_| invalid("invalid original sidecar request"))?;
    if request.schema_version != 1
        || request.profile != REQUEST_PROFILE
        || request.authority_generation != binding.authority_generation
        || request.consumption_command_id != binding.consumption_command_id
        || request.consumption_sequence != binding.consumption_sequence
        || request.attempt_id != binding.attempt_id
        || request.worker_id != binding.worker_id
        || request.consumption_sequence == 0
        || request.consumption_sequence >= 1 << 63
        || request.deadline_monotonic_ns == 0
        || request.deadline_monotonic_ns >= 1 << 63
    {
        return Err(invalid("sidecar request ownership differs"));
    }
    lab_core::validate_digest(&request.exchange_nonce)?;
    let prepared = unbase64(
        &request.prepared_request_base64,
        core::MAX_PREPARED_BYTES as usize,
        false,
    )?;
    let invocation = unbase64(
        &request.invocation_base64,
        core::MAX_INVOCATION_BYTES as usize,
        false,
    )?;
    for (bytes, reference) in [
        (&prepared, &instrument.prepared_request),
        (&invocation, &instrument.invocation),
    ] {
        if bytes.len() as u64 != reference.size_bytes
            || sagrada_lab::sha256(bytes) != reference.sha256
        {
            return Err(invalid("sidecar request originals differ from dispatch"));
        }
    }
    Ok(request)
}

fn response_body(frame: &[u8]) -> Result<&[u8], LabError> {
    if frame.len() < 4 {
        return Err(invalid("incomplete sidecar response header"));
    }
    let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
    if size == 0 || size > MAX_FRAME || frame.len() != size + 4 {
        return Err(invalid("sidecar response frame bound or length differs"));
    }
    Ok(&frame[4..])
}

fn checked_response(
    frame: &[u8],
    request: &WireRequest,
    instrument: &core::Instrument,
) -> Result<(WireResponse, Option<Vec<u8>>), LabError> {
    let response: WireResponse = serde_json::from_slice(response_body(frame)?)
        .map_err(|_| invalid("invalid sidecar response schema"))?;
    let fields: serde_json::Value = serde_json::from_slice(response_body(frame)?)
        .map_err(|_| invalid("invalid sidecar response JSON"))?;
    if fields.as_object().map(|v| v.len()) != Some(11) {
        return Err(invalid("sidecar response must include all nullable fields"));
    }
    if response.schema_version != 1
        || response.profile != RESPONSE_PROFILE
        || response.exchange_nonce != request.exchange_nonce
        || response.request_sha256 != instrument.prepared_request.sha256
        || !matches!(response.state.as_str(), "accepted" | "unknown")
        || !REASONS.contains(&response.reason.as_str())
        || response
            .call_id
            .as_ref()
            .is_some_and(|v| !prefixed_id(v, "fc-"))
        || response
            .input_id
            .as_ref()
            .is_some_and(|v| !prefixed_id(v, "in-"))
    {
        return Err(invalid("sidecar response exchange or state differs"));
    }
    let ack = match (
        &response.raw_ack_base64,
        &response.raw_ack_sha256,
        response.raw_ack_size,
    ) {
        (None, None, None) => None,
        (Some(raw), Some(hash), Some(size)) => {
            let raw = unbase64(raw, core::MAX_OBSERVATION_BYTES as usize, true)?;
            if size != raw.len() as u64 || sagrada_lab::sha256(&raw) != *hash {
                return Err(invalid("sidecar ACK identity differs"));
            }
            Some(raw)
        }
        _ => return Err(invalid("sidecar ACK fields are incomplete")),
    };
    if response.state == "accepted"
        && (response.reason != "single_input_acknowledged"
            || response.call_id.is_none()
            || response.input_id.is_none()
            || ack.as_ref().is_none_or(Vec::is_empty))
    {
        return Err(invalid("sidecar accepted label is incomplete"));
    }
    Ok((response, ack))
}

fn diagnostic(
    outcome: &IoOutcome,
    frame: &[u8],
    request: &WireRequest,
    instrument: &core::Instrument,
    now: u64,
) -> (&'static str, Option<Vec<u8>>) {
    match outcome {
        IoOutcome::ConnectFailed => ("modal_sidecar_connect_unknown", None),
        IoOutcome::PeerRefused => ("modal_sidecar_peer_refused", None),
        IoOutcome::WriteIncomplete => ("modal_sidecar_write_unknown", None),
        IoOutcome::ResponseIncomplete => ("modal_sidecar_read_unknown", None),
        IoOutcome::FrameOversized => ("modal_sidecar_frame_refused", None),
        IoOutcome::ResponseTrailing => ("modal_sidecar_trailing_refused", None),
        IoOutcome::ResponseUnterminated => (
            "modal_sidecar_eof_unknown",
            checked_response(frame, request, instrument)
                .ok()
                .and_then(|(_, ack)| ack),
        ),
        IoOutcome::ResponseComplete => match checked_response(frame, request, instrument) {
            Err(_) => ("modal_sidecar_invalid_response", None),
            Ok((response, ack)) => {
                if now >= request.deadline_monotonic_ns {
                    ("modal_sidecar_late_unknown", ack)
                } else if response.state == "accepted" {
                    ("modal_sidecar_ack_unqualified", ack)
                } else {
                    ("modal_sidecar_remote_unknown", ack)
                }
            }
        },
    }
}

/// Replay verifies referenced originals as well as the small recording itself.
/// Unknown generic embedding bytes retain their original opaque semantics.
pub(crate) fn original_references(
    raw: &[u8],
    binding: &core::ObservationBinding,
    instrument: &core::Instrument,
    private: &ArtifactStore,
) -> Result<Vec<core::ObjectRef>, LabError> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(raw) else {
        return Ok(vec![]);
    };
    if value.get("profile").and_then(serde_json::Value::as_str) != Some(ORIGINAL_PROFILE) {
        return Ok(vec![]);
    }
    let fields = lab_core::decode_record_json(raw)?;
    if fields.as_object().map(|v| v.len()) != Some(12) {
        return Err(invalid(
            "sidecar recording must include all nullable fields",
        ));
    }
    let original: Original =
        serde_json::from_value(fields).map_err(|_| invalid("invalid private sidecar recording"))?;
    if original.schema_version != 1
        || original.profile != ORIGINAL_PROFILE
        || original.external_outcome != "unknown"
        || original.expected_peer.pid <= 0
        || original.expected_peer.uid >= 1 << 31
        || original.expected_peer.gid >= 1 << 31
        || original.observed_monotonic_ns == 0
        || original.observed_monotonic_ns >= 1 << 63
        || original.diagnostic_code != binding.diagnostic_code
    {
        return Err(invalid("sidecar recording fields differ"));
    }
    let request_raw = read_original(private, &original.wire_request, MAX_FRAME)?;
    let request = validate_request(&request_raw, binding, instrument)?;
    let frame = read_original(private, &original.wire_response, MAX_RECORDED_WIRE)?;
    if original.request_bytes_written > (request_raw.len() + 4) as u64 {
        return Err(invalid("sidecar write count exceeds original request"));
    }
    let complete_send = original.request_bytes_written == (request_raw.len() + 4) as u64;
    match original.io_outcome {
        IoOutcome::ConnectFailed
            if original.observed_peer.is_some()
                || original.request_bytes_written != 0
                || !frame.is_empty() =>
        {
            return Err(invalid("sidecar connect failure shape differs"))
        }
        IoOutcome::PeerRefused
            if original.observed_peer.as_ref() == Some(&original.expected_peer)
                || original.request_bytes_written != 0
                || !frame.is_empty() =>
        {
            return Err(invalid("sidecar peer refusal shape differs"))
        }
        IoOutcome::WriteIncomplete
            if original.observed_peer.as_ref() != Some(&original.expected_peer)
                || complete_send
                || !frame.is_empty() =>
        {
            return Err(invalid("sidecar partial write shape differs"))
        }
        IoOutcome::ResponseIncomplete
        | IoOutcome::FrameOversized
        | IoOutcome::ResponseComplete
        | IoOutcome::ResponseTrailing
        | IoOutcome::ResponseUnterminated => {
            if !complete_send || original.observed_peer.as_ref() != Some(&original.expected_peer) {
                return Err(invalid("sidecar response lacks complete owned send"));
            }
            if matches!(
                original.io_outcome,
                IoOutcome::ResponseComplete | IoOutcome::ResponseUnterminated
            ) {
                response_body(&frame)?;
            }
            if original.io_outcome == IoOutcome::ResponseTrailing {
                if frame.len() < 5 {
                    return Err(invalid("sidecar trailing response lacks header"));
                }
                let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
                if size == 0 || size > MAX_FRAME || frame.len() != size + 5 {
                    return Err(invalid("sidecar trailing prefix shape differs"));
                }
            }
            if original.io_outcome == IoOutcome::FrameOversized {
                if frame.len() != 4
                    || (u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize <= MAX_FRAME
                        && frame != [0, 0, 0, 0])
                {
                    return Err(invalid("sidecar oversized header shape differs"));
                }
            }
        }
        _ => {}
    }
    let (expected, ack) = diagnostic(
        &original.io_outcome,
        &frame,
        &request,
        instrument,
        original.observed_monotonic_ns,
    );
    if original.diagnostic_code != expected {
        return Err(invalid("sidecar diagnostic differs from originals"));
    }
    let mut references = vec![original.wire_request, original.wire_response];
    match (original.raw_ack, ack) {
        (None, None) => {}
        (Some(reference), Some(expected)) => {
            if read_original(private, &reference, core::MAX_OBSERVATION_BYTES as usize)? != expected
            {
                return Err(invalid("sidecar retained raw ACK differs"));
            }
            references.push(reference);
        }
        _ => return Err(invalid("sidecar retained ACK reference differs")),
    }
    Ok(references)
}

/// An exact local-sidecar candidate, not provider issuer qualification. Only a
/// separately fixed trusted source verifier may bind it to worker admission.
pub(crate) struct AckCandidate {
    pub call_id: String,
    pub input_id: String,
    pub raw_ack: core::ObjectRef,
}
pub(crate) fn accepted_ack_candidate(
    binding: &core::ObservationBinding,
    instrument: &core::Instrument,
    private: &ArtifactStore,
) -> Result<AckCandidate, LabError> {
    let raw = read_original(
        private,
        &binding.raw_response,
        core::MAX_OBSERVATION_BYTES as usize,
    )?;
    original_references(&raw, binding, instrument, private)?;
    let original: Original = serde_json::from_slice(&raw)
        .map_err(|_| invalid("typed sidecar original is required for ACK qualification"))?;
    if original.profile != ORIGINAL_PROFILE
        || original.io_outcome != IoOutcome::ResponseComplete
        || original.diagnostic_code != "modal_sidecar_ack_unqualified"
    {
        return Err(invalid("sidecar ACK is not a complete on-time candidate"));
    }
    let request_raw = read_original(private, &original.wire_request, MAX_FRAME)?;
    let request = validate_request(&request_raw, binding, instrument)?;
    if original.observed_monotonic_ns >= request.deadline_monotonic_ns {
        return Err(invalid(
            "late sidecar ACK cannot qualify a new compute start",
        ));
    }
    let frame = read_original(private, &original.wire_response, MAX_RECORDED_WIRE)?;
    let (response, ack) = checked_response(&frame, &request, instrument)?;
    if response.state != "accepted"
        || response.reason != "single_input_acknowledged"
        || ack.as_ref().is_none_or(Vec::is_empty)
    {
        return Err(invalid("complete sidecar ACK candidate missing"));
    }
    Ok(AckCandidate {
        call_id: response.call_id.unwrap(),
        input_id: response.input_id.unwrap(),
        raw_ack: original
            .raw_ack
            .ok_or_else(|| invalid("private ACK original missing"))?,
    })
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn monotonic_ns() -> Result<u64, LabError> {
    Err(LabError::Invalid("host monotonic evidence requires Linux".into()))
}

#[cfg(target_os = "linux")]
pub(crate) fn monotonic_ns() -> Result<u64, LabError> {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: valid exclusive pointer; Linux CLOCK_MONOTONIC has no wall clock jumps.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) } != 0
        || ts.tv_sec < 0
        || ts.tv_nsec < 0
        || ts.tv_nsec >= 1_000_000_000
    {
        return Err(invalid("sidecar monotonic clock unavailable"));
    }
    (ts.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .and_then(|n| n.checked_add(ts.tv_nsec as u64))
        .filter(|n| *n > 0 && *n < 1 << 63)
        .ok_or_else(|| invalid("sidecar monotonic clock bound"))
}

#[cfg(target_os = "linux")]
fn nonce() -> Result<String, LabError> {
    let mut bytes = [0u8; 32];
    let mut n = 0;
    while n < bytes.len() {
        // SAFETY: the remaining initialized buffer is writable for its length.
        let status = unsafe { libc::getrandom(bytes[n..].as_mut_ptr().cast(), bytes.len() - n, 0) };
        if status > 0 {
            n += status as usize;
        } else if status < 0
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {
            continue;
        } else {
            return Err(invalid("sidecar exchange nonce unavailable"));
        }
    }
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[cfg(target_os = "linux")]
pub(crate) struct Socket(std::os::fd::OwnedFd);
#[cfg(target_os = "linux")]
impl Socket {
    #[cfg(test)]
    pub(crate) fn fixture(stream:std::os::unix::net::UnixStream)->Self{Self(stream.into())}
    /// Send one descriptor with the first accepted byte only. Partial writes
    /// continue without retransmitting SCM_RIGHTS. This grants no send permit.
    pub(crate) fn write_fd(&self, bytes:&[u8], descriptor:std::os::fd::BorrowedFd<'_>, deadline:u64)->usize {
        use std::os::fd::AsRawFd;
        if bytes.is_empty(){return 0;}
        loop {
            if monotonic_ns().map_or(true,|n|n>=deadline){return 0;}
            let mut control=[0usize;4];let mut iov=libc::iovec {iov_base:bytes.as_ptr().cast_mut().cast(),iov_len:bytes.len()};
            let mut message:libc::msghdr=unsafe{std::mem::zeroed()};message.msg_iov=&mut iov;message.msg_iovlen=1;
            message.msg_control=control.as_mut_ptr().cast();message.msg_controllen=unsafe{libc::CMSG_SPACE(std::mem::size_of::<i32>() as u32)} as usize;
            unsafe {let c=libc::CMSG_FIRSTHDR(&message);(*c).cmsg_level=libc::SOL_SOCKET;(*c).cmsg_type=libc::SCM_RIGHTS;(*c).cmsg_len=libc::CMSG_LEN(std::mem::size_of::<i32>() as u32) as usize;std::ptr::write_unaligned(libc::CMSG_DATA(c).cast::<i32>(),descriptor.as_raw_fd());}
            let n=unsafe{libc::sendmsg(self.0.as_raw_fd(),&message,libc::MSG_NOSIGNAL)};
            if n>0 {let n=n as usize;return n+self.write(&bytes[n..],deadline);}
            let e=std::io::Error::last_os_error();if n<0&&e.kind()==std::io::ErrorKind::Interrupted{continue;}
            if n<0&&e.kind()==std::io::ErrorKind::WouldBlock&&self.wait(libc::POLLOUT,deadline).is_ok(){continue;}return 0;
        }
    }
    /// Framed recvmsg owns every read, including final EOF, so unexpected
    /// ancillary descriptors cannot be silently discarded by plain recv.
    pub(crate) fn read_frame_fd(&self, maximum:usize, deadline:u64, eof:bool)
        ->(Vec<u8>,Vec<std::os::fd::OwnedFd>,IoOutcome) {
        use std::os::fd::{AsRawFd,FromRawFd};
        let mut raw=Vec::new();let mut descriptors=Vec::new();let mut target=4usize;
        loop {
            if raw.len()==4&&target==4 {let n=u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize;if n==0||n>maximum{return(raw,descriptors,IoOutcome::FrameOversized);}target=n+4;}
            let complete=raw.len()==target;
            if complete&&!eof{return(raw,descriptors,IoOutcome::ResponseComplete);}
            if monotonic_ns().map_or(true,|n|n>=deadline){return(raw,descriptors,if complete{IoOutcome::ResponseUnterminated}else{IoOutcome::ResponseIncomplete});}
            let mut buffer=[0u8;16*1024];let amount=if complete{1}else{buffer.len().min(target-raw.len())};
            let mut control=[0usize;16];let mut iov=libc::iovec{iov_base:buffer.as_mut_ptr().cast(),iov_len:amount};
            let mut message:libc::msghdr=unsafe{std::mem::zeroed()};message.msg_iov=&mut iov;message.msg_iovlen=1;message.msg_control=control.as_mut_ptr().cast();message.msg_controllen=std::mem::size_of_val(&control);
            let n=unsafe{libc::recvmsg(self.0.as_raw_fd(),&mut message,libc::MSG_CMSG_CLOEXEC)};
            if n>=0 {
                let mut valid=message.msg_flags&(libc::MSG_CTRUNC|libc::MSG_TRUNC)==0;
                unsafe {let mut c=libc::CMSG_FIRSTHDR(&message);while !c.is_null(){
                    let header=libc::CMSG_LEN(0) as usize;let length=(*c).cmsg_len;
                    if (*c).cmsg_level!=libc::SOL_SOCKET||(*c).cmsg_type!=libc::SCM_RIGHTS||length<header||(length-header)%std::mem::size_of::<i32>()!=0 {valid=false;}
                    else {let count=(length-header)/std::mem::size_of::<i32>();for index in 0..count {let fd=std::ptr::read_unaligned(libc::CMSG_DATA(c).cast::<i32>().add(index));if fd>=0{descriptors.push(std::os::fd::OwnedFd::from_raw_fd(fd));}else{valid=false;}}}
                    c=libc::CMSG_NXTHDR(&message,c);
                }}
                if n>0{raw.extend_from_slice(&buffer[..n as usize]);}
                if !valid||descriptors.len()>1{return(raw,descriptors,IoOutcome::ResponseTrailing);}
                if n==0{return(raw,descriptors,if complete{IoOutcome::ResponseComplete}else{IoOutcome::ResponseIncomplete});}
                if complete{return(raw,descriptors,IoOutcome::ResponseTrailing);}continue;
            }
            let e=std::io::Error::last_os_error();if e.kind()==std::io::ErrorKind::Interrupted{continue;}
            if e.kind()==std::io::ErrorKind::WouldBlock&&self.wait(libc::POLLIN,deadline).is_ok(){continue;}
            return(raw,descriptors,IoOutcome::ResponseIncomplete);
        }
    }
    fn wait(&self, events: i16, deadline: u64) -> Result<(), ()> {
        use std::os::fd::AsRawFd;
        loop {
            let left = deadline
                .checked_sub(monotonic_ns().map_err(|_| ())?)
                .ok_or(())?;
            if left == 0 {
                return Err(());
            }
            let timeout = left.div_ceil(1_000_000).min(i32::MAX as u64) as i32;
            let mut fd = libc::pollfd {
                fd: self.0.as_raw_fd(),
                events,
                revents: 0,
            };
            // SAFETY: one valid pollfd and bounded nonnegative timeout.
            let result = unsafe { libc::poll(&mut fd, 1, timeout) };
            if result < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            if result <= 0 || fd.revents & libc::POLLNVAL != 0 {
                return Err(());
            }
            // ERR/HUP can accompany readable bytes; recv/getsockopt determines
            // the truthful result. No second connect or send is initiated.
            return Ok(());
        }
    }
    pub(crate) fn connect(path: &Path, deadline: u64) -> Result<Self, ()> {
        use std::os::{
            fd::{AsRawFd, FromRawFd},
            unix::ffi::OsStrExt,
        };
        // SAFETY: no pointer arguments; ownership is immediately transferred.
        let fd = unsafe {
            libc::socket(
                libc::AF_UNIX,
                libc::SOCK_STREAM | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
                0,
            )
        };
        if fd < 0 {
            return Err(());
        }
        let socket = Self(unsafe { std::os::fd::OwnedFd::from_raw_fd(fd) });
        let bytes = path.as_os_str().as_bytes();
        // SAFETY: an all-zero sockaddr_un is valid storage; sun_path is checked.
        let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
        address.sun_family = libc::AF_UNIX as libc::sa_family_t;
        if bytes.len() >= address.sun_path.len() {
            return Err(());
        }
        for (to, from) in address.sun_path.iter_mut().zip(bytes) {
            *to = *from as libc::c_char;
        }
        if monotonic_ns().map_err(|_| ())? >= deadline {
            return Err(());
        }
        let len = (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
            as libc::socklen_t;
        // SAFETY: address has the correct Unix family, extent and terminal NUL.
        let status = unsafe {
            libc::connect(
                socket.0.as_raw_fd(),
                (&address as *const libc::sockaddr_un).cast(),
                len,
            )
        };
        if status != 0 {
            let errno = std::io::Error::last_os_error().raw_os_error();
            if !matches!(errno, Some(libc::EINPROGRESS | libc::EAGAIN | libc::EINTR)) {
                return Err(());
            }
            socket.wait(libc::POLLOUT, deadline)?;
            let mut error: libc::c_int = 0;
            let mut size = std::mem::size_of_val(&error) as libc::socklen_t;
            // SAFETY: valid writable integer buffer and its exact size.
            if unsafe {
                libc::getsockopt(
                    socket.0.as_raw_fd(),
                    libc::SOL_SOCKET,
                    libc::SO_ERROR,
                    (&mut error as *mut libc::c_int).cast(),
                    &mut size,
                )
            } != 0
                || error != 0
                || size as usize != std::mem::size_of_val(&error)
            {
                return Err(());
            }
        }
        Ok(socket)
    }
    pub(crate) fn peer(&self) -> Result<Peer, ()> {
        use std::os::fd::AsRawFd;
        // SAFETY: ucred is plain initialized scalar storage.
        let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
        let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
        // SAFETY: valid output buffer of the expected SO_PEERCRED extent.
        if unsafe {
            libc::getsockopt(
                self.0.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_PEERCRED,
                (&mut cred as *mut libc::ucred).cast(),
                &mut size,
            )
        } != 0
            || size as usize != std::mem::size_of_val(&cred)
            || cred.pid <= 0
        {
            return Err(());
        }
        Ok(Peer {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }
    pub(crate) fn write(&self, bytes: &[u8], deadline: u64) -> usize {
        use std::os::fd::AsRawFd;
        let mut n = 0;
        while n < bytes.len() {
            if monotonic_ns().map_or(true, |now| now >= deadline) {
                break;
            }
            // SAFETY: a borrowed readable extent; MSG_NOSIGNAL prevents SIGPIPE.
            let status = unsafe {
                libc::send(
                    self.0.as_raw_fd(),
                    bytes[n..].as_ptr().cast(),
                    bytes.len() - n,
                    libc::MSG_NOSIGNAL,
                )
            };
            if status > 0 {
                n += status as usize;
                continue;
            }
            let error = std::io::Error::last_os_error();
            if status < 0 && error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if status < 0
                && error.kind() == std::io::ErrorKind::WouldBlock
                && self.wait(libc::POLLOUT, deadline).is_ok()
            {
                continue;
            }
            break;
        }
        n
    }
    pub(crate) fn read_to(&self, bytes: &mut Vec<u8>, target: usize, deadline: u64) -> bool {
        use std::os::fd::AsRawFd;
        while bytes.len() < target {
            if monotonic_ns().map_or(true, |now| now >= deadline) {
                return false;
            }
            let mut buffer = [0u8; 16 * 1024];
            let extent = buffer.len().min(target - bytes.len());
            // SAFETY: writable bounded stack buffer; the fd remains owned.
            let status =
                unsafe { libc::recv(self.0.as_raw_fd(), buffer.as_mut_ptr().cast(), extent, 0) };
            if status > 0 {
                bytes.extend_from_slice(&buffer[..status as usize]);
                continue;
            }
            let error = std::io::Error::last_os_error();
            if status < 0 && error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if status < 0
                && error.kind() == std::io::ErrorKind::WouldBlock
                && self.wait(libc::POLLIN, deadline).is_ok()
            {
                continue;
            }
            return false;
        }
        true
    }
    pub(crate) fn read_end(&self, bytes: &mut Vec<u8>, deadline: u64) -> IoOutcome {
        use std::os::fd::AsRawFd;
        loop {
            if monotonic_ns().map_or(true, |now| now >= deadline) {
                return IoOutcome::ResponseUnterminated;
            }
            let mut extra = 0u8;
            // SAFETY: one writable byte; at most one trailing byte is retained.
            let status =
                unsafe { libc::recv(self.0.as_raw_fd(), (&mut extra as *mut u8).cast(), 1, 0) };
            if status == 0 {
                return IoOutcome::ResponseComplete;
            }
            if status > 0 {
                bytes.push(extra);
                return IoOutcome::ResponseTrailing;
            }
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            if error.kind() == std::io::ErrorKind::WouldBlock
                && self.wait(libc::POLLIN, deadline).is_ok()
            {
                continue;
            }
            return IoOutcome::ResponseUnterminated;
        }
    }
}

#[cfg(target_os = "linux")]
fn exchange_linux(
    configured: &FixedUnixSidecar,
    invocation: &RemoteInvocation,
    deadline: Instant,
    private: &ArtifactStore,
) -> Result<EmbeddingReport, LabError> {
    // Sample CLOCK_MONOTONIC before Instant: translation is conservative and
    // cannot add the measurement interval to the already-consumed deadline.
    let clock_before = monotonic_ns()?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| invalid("remote send permit expired; obligation retained"))?;
    let remaining = u64::try_from(remaining.as_nanos())
        .map_err(|_| invalid("sidecar deadline bound"))?
        .min(MAX_LEASE_NS);
    let absolute = clock_before
        .checked_add(remaining)
        .filter(|v| *v < 1 << 63)
        .ok_or_else(|| invalid("sidecar absolute deadline bound"))?;
    let request = WireRequest {
        schema_version: 1,
        profile: REQUEST_PROFILE.into(),
        exchange_nonce: nonce()?,
        authority_generation: invocation.ticket.authority_generation.clone(),
        consumption_command_id: invocation.ticket.consumption_command_id.clone(),
        consumption_sequence: invocation.ticket.consumption_sequence,
        attempt_id: invocation.ticket.attempt_id.clone(),
        worker_id: invocation.ticket.worker_id.clone(),
        deadline_monotonic_ns: absolute,
        prepared_request_base64: STANDARD.encode(&invocation.prepared_request_bytes),
        invocation_base64: STANDARD.encode(&invocation.invocation_bytes),
    };
    let request_raw = serde_json::to_vec(&request).map_err(storage)?;
    if request_raw.is_empty() || request_raw.len() > MAX_FRAME {
        return Err(invalid("sidecar request frame bound"));
    }
    let request_ref = retain(private, &request_raw)?;
    let mut outbound = (request_raw.len() as u32).to_be_bytes().to_vec();
    outbound.extend_from_slice(&request_raw);
    let mut original = Original {
        schema_version: 1,
        profile: ORIGINAL_PROFILE.into(),
        wire_request: request_ref,
        wire_response: core::ObjectRef {
            sha256: String::new(),
            size_bytes: 0,
        },
        raw_ack: None,
        expected_peer: configured.peer.clone(),
        observed_peer: None,
        request_bytes_written: 0,
        io_outcome: IoOutcome::ConnectFailed,
        observed_monotonic_ns: 0,
        diagnostic_code: String::new(),
        external_outcome: "unknown".into(),
    };
    let mut frame = Vec::new();
    if let Ok(socket) = Socket::connect(&configured.path, absolute) {
        original.observed_peer = socket.peer().ok();
        original.io_outcome = IoOutcome::PeerRefused;
        if original.observed_peer.as_ref() == Some(&configured.peer) {
            original.io_outcome = IoOutcome::WriteIncomplete;
            original.request_bytes_written = socket.write(&outbound, absolute) as u64;
            if original.request_bytes_written == outbound.len() as u64 {
                original.io_outcome = IoOutcome::ResponseIncomplete;
                // Receive-only grace retains a late ACK; it never permits a
                // fresh or continued request send after the original deadline.
                let receive_deadline = absolute
                    .checked_add(RECEIVE_GRACE_NS)
                    .ok_or_else(|| invalid("sidecar receive deadline overflow"))?;
                if socket.read_to(&mut frame, 4, receive_deadline) {
                    let size = u32::from_be_bytes(frame[..4].try_into().unwrap()) as usize;
                    if size == 0 || size > MAX_FRAME {
                        original.io_outcome = IoOutcome::FrameOversized;
                    } else if socket.read_to(&mut frame, size + 4, receive_deadline) {
                        original.io_outcome = socket.read_end(&mut frame, receive_deadline);
                    }
                }
            }
        }
    }
    original.observed_monotonic_ns = monotonic_ns()?;
    let (diagnostic_code, ack) = diagnostic(
        &original.io_outcome,
        &frame,
        &request,
        &invocation.instrument,
        original.observed_monotonic_ns,
    );
    original.diagnostic_code = diagnostic_code.into();
    original.wire_response = retain(private, &frame)?;
    original.raw_ack = ack.as_deref().map(|raw| retain(private, raw)).transpose()?;
    let raw_response =
        lab_core::canonical_record_bytes(&serde_json::to_value(&original).map_err(storage)?)?;
    if raw_response.len() as u64 > core::MAX_OBSERVATION_BYTES {
        return Err(invalid(
            "sidecar recording exceeds original observation bound",
        ));
    }
    Ok(EmbeddingReport {
        raw_response,
        diagnostic_code: diagnostic_code.into(),
    })
}
