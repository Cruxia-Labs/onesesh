//! Bounded private create exchange. A transport observation cannot settle an
//! execution or promote the provider response to a verified phase.
use super::native_create_observation::{Journal, MAX_FRAME};
use crate::modal_sidecar::{monotonic_ns, IoOutcome, Peer, Socket};
use crate::systemd_identity::{ObservedUnit, PidLifetime};
use crate::{storage, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_artifacts::{ArtifactRef, ArtifactStore};
use lab_core::{validate_digest, LabError};
use serde_json::Value;
use std::fs::File;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

pub struct NativeCheckpointSocket {
    pub(crate) deployment_sha256: String,
    wire_sha256: Option<String>,
    path: PathBuf,
    peer: Peer,
    receiver_lifetime: PidLifetime,
    receiver_start_ticks: u64,
    installed: Option<(ObservedUnit, String)>,
}

fn invalid(reason: &str) -> LabError {
    LabError::Invalid(reason.into())
}

impl NativeCheckpointSocket {
    /// Selected by a trusted embedding. Service enrollment must independently
    /// qualify the loaded receiver, endpoint and process lifetime.
    pub fn for_embedding(
        path: &Path,
        peer: (i32, u32, u32),
        start_ticks: u64,
        deployment_sha256: String,
        wire_sha256: String,
    ) -> Result<Self, LabError> {
        Self::from_peer(path,peer,start_ticks,deployment_sha256,Some(wire_sha256))
    }

    pub(crate) fn native_wire_sha256(&self) -> Result<&str,LabError> {
        self.wire_sha256.as_deref().ok_or_else(||invalid("A fixed native wire selection is required"))
    }
    fn from_peer(path:&Path, peer:(i32,u32,u32), start_ticks:u64, deployment_sha256:String,
            wire_sha256:Option<String>) -> Result<Self,LabError> {
        let bytes = path.as_os_str().as_bytes();
        if !path.is_absolute()
            || bytes.len() >= 100
            || bytes.contains(&0)
            || path.components().any(|part| {
                !matches!(
                    part,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            })
            || peer.0 <= 0
            || start_ticks == 0
        {
            return Err(invalid("Invalid native checkpoint socket selection"));
        }
        validate_digest(&deployment_sha256)?;
        if let Some(wire) = &wire_sha256 { validate_digest(wire)?; }
        let selected = Self {
            deployment_sha256,
            wire_sha256,
            path: path.to_owned(),
            peer: Peer {
                pid: peer.0,
                uid: peer.1,
                gid: peer.2,
            },
            receiver_lifetime: PidLifetime::open(peer.0 as u32)?,
            receiver_start_ticks: start_ticks,
            installed: None,
        };
        selected.check_receiver()?;
        Ok(selected)
    }

    /// Bind the socket and deployment from the exact configuration used by
    /// the observed service. The caller supplies the selected service uid/gid
    /// and the Rust-prepared wire pin. This does not grant execution authority.
    pub fn from_systemd(
        observed: ObservedUnit,
        config: &[u8],
        receiver_uid: u32,
        receiver_gid: u32,
        wire_sha256: String,
    ) -> Result<Self, LabError> {
        if config.is_empty() || config.len() > 64 * 1024 {
            return Err(invalid("Native receiver config bound"));
        }
        let digest = sagrada_lab::sha256(config);
        observed.require_native_sidecar(&digest)?;
        let value: Value = serde_json::from_slice(config).map_err(storage)?;
        // SAFETY: these calls only read coordinator process credentials.
        let (pid, uid, gid) = unsafe { (std::process::id(), libc::geteuid(), libc::getegid()) };
        if lab_core::canonical_artifact_record_bytes_v1(&value)? != config
            || value["schema"] != "native-checkpoint-sidecar-service/1"
            || value["daemon_peer"] != serde_json::json!([pid, uid, gid])
            || value["daemon_start_ticks"].as_u64() != Some(Self::observe_start_ticks(pid as i32)?)
            || receiver_uid == uid
            || receiver_uid == 0
            || receiver_gid != gid
            || value["deployment"]["schema"] != "native-checkpoint-sandbox-deployment/1"
        {
            return Err(invalid(
                "Installed native receiver config or coordinator binding differs",
            ));
        }
        let path = value["socket_path"]
            .as_str()
            .ok_or_else(|| invalid("Native socket path missing"))?;
        let deploy = lab_core::canonical_record_bytes(&value["deployment"])?;
        let receiver = observed.main_pid() as i32;
        let mut target = Self::for_embedding(
            Path::new(path),
            (receiver, receiver_uid, receiver_gid),
            Self::observe_start_ticks(receiver)?,
            sagrada_lab::sha256(&deploy),
            wire_sha256,
        )?;
        target.installed = Some((observed, digest));
        target.check_receiver()?;
        let deadline = monotonic_ns()?.saturating_add(1_000_000_000);
        let ready = Socket::connect(&target.path, deadline)
            .map_err(|_| invalid("Installed native socket is not accepting connections"))?;
        if ready.peer().ok().as_ref() != Some(&target.peer) {
            return Err(invalid(
                "Installed native socket peer differs from the service",
            ));
        }
        target.check_receiver()?;
        Ok(target)
    }

    /// Read a process start time for a trusted launcher's observed PID.
    /// This value alone establishes no release or provider authority.
    pub fn observe_start_ticks(pid: i32) -> Result<u64, LabError> {
        if pid <= 0 {
            return Err(invalid("Invalid native receiver PID"));
        }
        let mut raw = String::new();
        File::open(format!("/proc/{pid}/stat"))
            .map_err(storage)?
            .take(4097)
            .read_to_string(&mut raw)
            .map_err(storage)?;
        if raw.len() > 4096 || !raw.starts_with(&format!("{pid} (")) {
            return Err(invalid("Invalid native receiver process stat"));
        }
        raw.rsplit_once(") ")
            .and_then(|(_, tail)| tail.split_ascii_whitespace().nth(19))
            .and_then(|ticks| ticks.parse().ok())
            .filter(|ticks| *ticks > 0)
            .ok_or_else(|| invalid("Native receiver start time unavailable"))
    }

    fn check_receiver(&self) -> Result<(), LabError> {
        if let Some((source, digest)) = &self.installed {
            source.require_native_sidecar(digest)?;
        }
        self.receiver_lifetime.check()?;
        if Self::observe_start_ticks(self.peer.pid)? != self.receiver_start_ticks {
            return Err(invalid("Native receiver process start changed"));
        }
        self.receiver_lifetime.check()
    }

    pub(crate) fn exchange(&self, store: &Store, raw: &[u8]) -> Result<ArtifactRef, LabError> {
        self.exchange_private(&store.private_artifacts, raw)
    }

    fn exchange_private(
        &self,
        private: &ArtifactStore,
        raw: &[u8],
    ) -> Result<ArtifactRef, LabError> {
        let frame = Prepared::decode(raw, self)?;
        // Keep the exact request before any network effect. Transport errors
        // are observations of this attempt and never grant another send.
        let request = private.put(raw).map_err(storage)?;
        let (sent, response, outcome) = self.once(raw, frame.deadline);
        let observed_monotonic_ns = monotonic_ns().ok();
        let observed = if response.is_empty() {
            None
        } else {
            Some(private.put(&response).map_err(storage)?)
        };
        let journal = Journal {
            schema: "native-checkpoint-create-exchange/2".into(),
            request,
            response_frame: observed,
            sent_bytes: sent,
            io_outcome: outcome,
            observed_monotonic_ns,
            attempt_id: frame.attempt_id,
            consumption_sequence: frame.sequence,
        };
        let journal =
            lab_core::canonical_record_bytes(&serde_json::to_value(journal).map_err(storage)?)?;
        private.put(&journal).map_err(storage)
    }

    fn once(&self, raw: &[u8], deadline: u64) -> (usize, Vec<u8>, IoOutcome) {
        if self.check_receiver().is_err() {
            return (0, Vec::new(), IoOutcome::PeerRefused);
        }
        let Ok(socket) = Socket::connect(&self.path, deadline) else {
            return (0, Vec::new(), IoOutcome::ConnectFailed);
        };
        if socket.peer().ok().as_ref() != Some(&self.peer) || self.check_receiver().is_err() {
            return (0, Vec::new(), IoOutcome::PeerRefused);
        }
        let mut packet = Vec::with_capacity(4 + raw.len());
        packet.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        packet.extend_from_slice(raw);
        let sent = socket.write(&packet, deadline);
        if sent != packet.len() {
            return (sent, Vec::new(), IoOutcome::WriteIncomplete);
        }
        let (response, descriptors, outcome) = socket.read_frame_fd(MAX_FRAME, deadline, true);
        if !descriptors.is_empty() {
            return (sent, response, IoOutcome::ResponseTrailing);
        }
        (sent, response, outcome)
    }
}

struct Prepared {
    attempt_id: String,
    sequence: u64,
    deadline: u64,
}

impl Prepared {
    fn decode(raw: &[u8], selected: &NativeCheckpointSocket) -> Result<Self, LabError> {
        if raw.is_empty() || raw.len() > MAX_FRAME {
            return Err(invalid("Native checkpoint request exceeds frame bound"));
        }
        let outer: Value = serde_json::from_slice(raw).map_err(storage)?;
        let encoded = outer["frame_base64"]
            .as_str()
            .ok_or_else(|| invalid("Native frame missing"))?;
        let inner_bytes = STANDARD.decode(encoded).map_err(storage)?;
        let inner: Value = serde_json::from_slice(&inner_bytes).map_err(storage)?;
        if outer["schema"] != "native-checkpoint-sidecar-request/1"
            || inner["phase"] != "create"
            || outer["ticket"]["deployment_sha256"] != selected.deployment_sha256
            || inner["prepared_proto_sha256"] != selected.native_wire_sha256()?
        {
            return Err(invalid("Native create frame target differs"));
        }
        let attempt = inner["attempt_id"]
            .as_str()
            .ok_or_else(|| invalid("Native attempt missing"))?;
        let sequence = inner["consumption_sequence"]
            .as_u64()
            .filter(|value| *value > 0)
            .ok_or_else(|| invalid("Native consumption sequence missing"))?;
        let deadline = inner["deadline_monotonic_ns"]
            .as_u64()
            .ok_or_else(|| invalid("Native deadline missing"))?;
        Ok(Self {
            attempt_id: attempt.into(),
            sequence,
            deadline,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::io::{Read, Write};
    use std::os::unix::net::UnixListener;
    use std::time::{Duration, Instant};

    #[test]
    fn binds_kernel_peer_and_retains_complete_or_lost_create_reply() {
        for (wrong_peer, truncate) in [(true, false), (false, true), (false, false)] {
            let root = tempfile::tempdir_in("/tmp").unwrap();
            let artifact = ArtifactStore::create(&root.path().join("private")).unwrap();
            let path = root.path().join("receiver.sock");
            let listener = UnixListener::bind(&path).unwrap();
            // SAFETY: getuid/getgid only read kernel process credentials.
            let peer = unsafe { (std::process::id() as i32, libc::geteuid(), libc::getegid()) };
            let deployment = "1".repeat(64);
            let wire = b"disposable create";
            let ticket = json!({"authority_generation":"test-generation", "attempt_id":"test-attempt",
                "worker_id":"test-worker", "consumption_command_id":"test-start", "deployment_sha256":deployment});
            let raw = super::super::native_create::create_frame(
                &ticket,
                wire,
                &json!({"receipt":{"sequence":18}}),
                Instant::now() + Duration::from_secs(5),
            )
            .unwrap();
            let ticks = NativeCheckpointSocket::observe_start_ticks(peer.0).unwrap();
            let selected = NativeCheckpointSocket::for_embedding(
                &path,
                (peer.0, peer.1 + u32::from(wrong_peer), peer.2),
                ticks,
                deployment.clone(),
                sagrada_lab::sha256(wire),
            )
            .unwrap();

            std::thread::scope(|scope| {
                let accepted = scope.spawn(|| {
                    let (mut stream, _) = listener.accept().unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(5)))
                        .unwrap();
                    let mut header = [0; 4];
                    if wrong_peer {
                        assert_eq!(stream.read(&mut header).unwrap(), 0);
                        return;
                    }
                    stream.read_exact(&mut header).unwrap();
                    assert_eq!(u32::from_be_bytes(header) as usize, raw.len());
                    let mut body = vec![0; raw.len()];
                    stream.read_exact(&mut body).unwrap();
                    assert_eq!(body, raw);
                    let outer: Value = serde_json::from_slice(&body).unwrap();
                    let inner = STANDARD
                        .decode(outer["frame_base64"].as_str().unwrap())
                        .unwrap();
                    let reply = lab_core::canonical_record_bytes(&json!({
                        "schema":"native-checkpoint-phase-original/1", "phase":"create",
                        "frame_sha256":sagrada_lab::sha256(&inner), "deployment_sha256":deployment,
                        "state":"unknown",
                    }))
                    .unwrap();
                    stream
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .unwrap();
                    stream
                        .write_all(if truncate { &reply[..3] } else { &reply })
                        .unwrap();
                });
                let recorded = selected.exchange_private(&artifact, &raw).unwrap();
                accepted.join().unwrap();
                let record: Value =
                    serde_json::from_slice(&artifact.read(&recorded.sha256).unwrap()).unwrap();
                assert_eq!(record["attempt_id"], "test-attempt");
                assert_eq!(record["consumption_sequence"], 18);
                assert_eq!(
                    record["sent_bytes"],
                    if wrong_peer { 0 } else { raw.len() + 4 }
                );
                assert_eq!(
                    artifact
                        .read(record["request"]["sha256"].as_str().unwrap())
                        .unwrap(),
                    raw,
                );
                if wrong_peer {
                    assert_eq!(record["io_outcome"], "peer_refused");
                    assert!(record["response_frame"].is_null());
                } else {
                    let response = artifact
                        .read(record["response_frame"]["sha256"].as_str().unwrap())
                        .unwrap();
                    assert_eq!(response.len() == 7, truncate);
                    assert_eq!(
                        super::super::native_create_observation::response_matches(
                            &raw,
                            &response,
                            record["observed_monotonic_ns"].as_u64(),
                        ),
                        !truncate
                    );
                    assert_eq!(
                        record["io_outcome"],
                        if truncate {
                            "response_incomplete"
                        } else {
                            "response_complete"
                        }
                    );
                }
            });
        }
    }

    #[test]
    fn refuses_stale_start_and_does_not_connect_after_receiver_exits() {
        let mut child = std::process::Command::new("/bin/sleep")
            .arg("5")
            .spawn()
            .unwrap();
        // SAFETY: reads this process's effective ids, inherited by the child.
        let peer = unsafe { (child.id() as i32, libc::geteuid(), libc::getegid()) };
        let root = tempfile::tempdir_in("/tmp").unwrap();
        let path = root.path().join("candidate.sock");
        let listener = UnixListener::bind(&path).unwrap();
        listener.set_nonblocking(true).unwrap();
        let ticks = NativeCheckpointSocket::observe_start_ticks(peer.0).unwrap();
        let select = |start| {
            NativeCheckpointSocket::for_embedding(
                &path,
                peer,
                start,
                "1".repeat(64),
                "2".repeat(64),
            )
        };
        assert!(select(ticks + 1).is_err());
        let selected = select(ticks).unwrap();
        child.kill().unwrap();
        child.wait().unwrap();
        let deadline = monotonic_ns().unwrap() + 1_000_000_000;
        let (sent, received, kind) = selected.once(b"disposable", deadline);
        assert_eq!(kind, IoOutcome::PeerRefused);
        assert_eq!(sent, 0);
        assert!(received.is_empty());
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }
}

/// An already running, independently selected OLMo sender. The parent socket
/// retains its verified manager identity and rechecks the peer per exchange.
pub struct OlmoProbeSocket {
    socket: NativeCheckpointSocket,
    config_sha256: String,
    generation: String,
    request_sha256:String,
    role:lab_core::olmo::Role,
}

impl OlmoProbeSocket {
    pub fn from_systemd(
        observed: ObservedUnit, config: &[u8], receiver_uid: u32, receiver_gid: u32,
    ) -> Result<Self, LabError> {
        if config.is_empty() || config.len() > 65536 {
            return Err(invalid("OLMo sidecar configuration size differs"));
        }
        let config_sha256 = sagrada_lab::sha256(config);
        let value = lab_core::decode_record_json(config)?;
        let executable = value["release"]["interpreter_path"].as_str().ok_or_else(||invalid("Installed OLMo interpreter missing"))?;
        observed.require_olmo_probe_sidecar(&config_sha256,executable)?;
        let pid = std::process::id();
        // SAFETY: these calls only read coordinator credentials.
        let (uid,gid) = unsafe { (libc::geteuid(), libc::getegid()) };
        if lab_core::canonical_record_bytes(&value)? != config
            || value["schema"] != "olmo-gpu-probe-sidecar/2"
            || !matches!(value["release"]["schema"].as_str(),Some("olmo-gpu-probe-sender-release/1"|"olmo-gpu-probe-sender-release/2"|"olmo-gpu-role-sender-release/1"))
            || value["daemon_peer"] != serde_json::json!([pid,uid,gid])
            || value["daemon_start_ticks"].as_u64() != Some(NativeCheckpointSocket::observe_start_ticks(pid as i32)?)
            || receiver_uid == 0 || receiver_uid == uid || receiver_gid != gid {
            return Err(invalid("OLMo sidecar process, config or credential scope differs"));
        }
        let text = |k: &str| value[k].as_str().ok_or_else(|| invalid("OLMo sidecar selection missing"));
        let release = &value["release"];
        let dep_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(&release["deployment"])?);
        let d=&release["deployment"];
        let pin=d["request_sha256"].as_str().unwrap_or_default();
        let role=match (d["schema"].as_str(),pin,d["role"].as_str()) {
            (Some("olmo-gpu-probe-deployment/1"),lab_core::olmo::PROBE,None)=>lab_core::olmo::Role::Inspector,
            (Some("olmo-gpu-parent-deployment/1"),lab_core::olmo::PARENT,None)=>lab_core::olmo::Role::Parent,
            (Some("olmo-gpu-stage-deployment/1"),"",Some(label))=>{
                super::olmo_numerical::endpoint(d)?;
                match label{"writer"=>lab_core::olmo::Role::Writer,"read_update2"=>lab_core::olmo::Role::ReadUpdate2,
                    "read_update3"=>lab_core::olmo::Role::ReadUpdate3,_=>return Err(invalid("Unknown OLMo numerical stage"))}
            }
            _=>return Err(invalid("OLMo sender deployment role differs")),
        };
        let public = super::olmo_probe::public_inspector::Contract::from_sender(release, role)?.is_some();
        let profile = match role {
            lab_core::olmo::Role::Inspector if public => "olmo-gpu-probe-sender-release/2",
            lab_core::olmo::Role::Inspector => "olmo-gpu-probe-sender-release/1",
            _ => "olmo-gpu-role-sender-release/1",
        };
        if release["deployment_sha256"] != dep_sha || release["schema"]!=profile {return Err(invalid("OLMo sender deployment digest or source profile differs"));}
        let selection_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(release)?);
        let generation = release["generation"].as_str().ok_or_else(||invalid("OLMo sender generation missing"))?;
        lab_core::validate_id(generation)?;
        let receiver = observed.main_pid() as i32;
        let mut socket = NativeCheckpointSocket::from_peer(
            Path::new(text("socket_path")?), (receiver, receiver_uid, receiver_gid),
            NativeCheckpointSocket::observe_start_ticks(receiver)?,
            dep_sha, None,
        )?;
        socket.installed = Some((observed,config_sha256.clone()));
        socket.check_receiver()?;
        let deadline = monotonic_ns()?.saturating_add(1_000_000_000);
        let greeting = Socket::connect(&socket.path,deadline)
            .map_err(|_| invalid("OLMo sidecar does not accept local connections"))?;
        if greeting.peer().ok().as_ref() != Some(&socket.peer) {
            return Err(invalid("OLMo sidecar greeting peer differs"));
        }
        Ok(Self { socket, config_sha256:selection_sha, generation:generation.into(), request_sha256:pin.into(),role })
    }

    pub(crate) fn check_current(&self) -> Result<(),LabError> { self.socket.check_receiver() }
    pub fn role(&self)->lab_core::olmo::Role {self.role}
    pub fn request_sha256(&self)->&str {&self.request_sha256}
    pub fn config_sha256(&self) -> &str { &self.config_sha256 }
    pub(crate) fn deployment_sha256(&self) -> &str { &self.socket.deployment_sha256 }
    pub(crate) fn generation(&self) -> &str { &self.generation }

    pub fn capture_peer(&self)->[u64;4] {
        let p=&self.socket.peer;
        [p.pid as u64,p.uid as u64,p.gid as u64,self.socket.receiver_start_ticks]
    }

    pub(super) fn read_once(&self, query: &[u8], deadline:u64) -> Result<(Vec<u8>,u64),LabError> {
        self.check_current()?;
        let (sent,response,state)=self.socket.once(query,deadline);
        let observed=monotonic_ns()?;
        if state!=IoOutcome::ResponseComplete || sent!=query.len()+4 || observed>=deadline {
            return Err(invalid("OLMo readback incomplete; consumed start stays unresolved"));
        }
        Ok((response,observed))
    }

    pub(super) fn send_bootstrap(&self,archive:&ArtifactStore,frame:&[u8],attempt:&str,sequence:u64,deadline:u64)->Result<ArtifactRef,LabError>{
        if !matches!(self.role,lab_core::olmo::Role::Writer|lab_core::olmo::Role::ReadUpdate2|lab_core::olmo::Role::ReadUpdate3) ||
            frame.len()>MAX_FRAME {return Err(invalid("Numerical bootstrap selection differs"));}
        let request=archive.put(frame).map_err(storage)?;
        let (sent,response,outcome)=self.socket.once(frame,deadline);
        let observed=monotonic_ns().ok();
        let response=if response.is_empty(){None}else{Some(archive.put(&response).map_err(storage)?)};
        let journal=Journal{schema:"olmo-numerical-stdin-exchange/1".into(),request,response_frame:response,
            sent_bytes:sent,io_outcome:outcome,observed_monotonic_ns:observed,attempt_id:attempt.into(),consumption_sequence:sequence};
        archive.put(&lab_core::canonical_record_bytes(&serde_json::to_value(journal).map_err(storage)?)?).map_err(storage)
    }
    pub(crate) fn send(
        &self, archive: &ArtifactStore, frame: &[u8], attempt: &str, sequence: u64, deadline: u64,
    ) -> Result<ArtifactRef, LabError> {
        let request = archive.put(frame).map_err(storage)?;
        // Once this point is reached even a truncated acknowledgement retains the
        // original obligation. No fallback transport or retry is permitted.
        let (sent, response, outcome) = self.socket.once(frame,deadline);
        let observed = monotonic_ns().ok();
        let response = if response.is_empty() {None} else {Some(archive.put(&response).map_err(storage)?)};
        let profile=if matches!(self.role,lab_core::olmo::Role::Inspector|lab_core::olmo::Role::Parent) {"olmo-gpu-probe-create-exchange/1"} else {"olmo-gpu-numerical-create-exchange/1"};
        let journal = Journal {schema:profile.into(), request,
            response_frame:response, sent_bytes:sent, io_outcome:outcome, observed_monotonic_ns:observed,
            attempt_id:attempt.into(), consumption_sequence:sequence};
        let raw = lab_core::canonical_record_bytes(&serde_json::to_value(journal).map_err(storage)?)?;
        archive.put(&raw).map_err(storage)
    }
}
