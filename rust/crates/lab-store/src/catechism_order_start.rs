//! The administrative enrollment selects one numerical request and one Unix peer.
//! The normal HTTP caller can recover the original receipt but cannot acquire that peer.
use crate::{execution::StartInvocation, Event, Receipt, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{
    catechism_order::{digest, id, require, sha, Selection},
    Envelope, LabError,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
        io::AsRawFd,
        net::UnixStream,
    },
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

fn invalid(msg: &str) -> LabError {
    LabError::Invalid(msg.into())
}
fn unavailable(_: std::io::Error) -> LabError {
    LabError::Storage("ORDER sender or configuration unavailable".into())
}
fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str, LabError> {
    value[key]
        .as_str()
        .ok_or_else(|| invalid("Incomplete enrolled ORDER identity"))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Enrollment {
    schema: String,
    selection: Selection,
    create_request_sha256: String,
    create_request_bytes: u64,
    calibration_witness: Value,
    sender_socket: PathBuf,
    sender_device: u64,
    sender_inode: u64,
    sender_pid: i32,
    sender_uid: u32,
    sender_gid: u32,
    #[serde(skip)]
    pin: String,
}
pub struct Peer {
    stream: UnixStream,
    config_sha256: String,
}
pub struct Handoff {
    peer: Peer,
    bytes: Vec<u8>,
    deadline: Instant,
}
pub enum Admission {
    Retained(Receipt),
    Fresh { receipt: Receipt, handoff: Handoff },
}

impl Enrollment {
    pub fn load(path: &Path, expected: &str) -> Result<Self, LabError> {
        lab_core::validate_digest(expected)?;
        require(
            path.is_absolute() && path.canonicalize().map_err(unavailable)? == path,
            "Expected a canonical ORDER config path",
        )?;
        let file = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
            .map_err(unavailable)?;
        let meta = file.metadata().map_err(unavailable)?;
        require(
            meta.is_file()
                && meta.nlink() == 1
                && (1..=32768).contains(&meta.len())
                && meta.mode() & 0o022 == 0
                && (meta.uid() == 0 || meta.uid() == unsafe { libc::geteuid() }),
            "Config ownership or size differs",
        )?;
        let mut bytes = Vec::new();
        file.take(32769)
            .read_to_end(&mut bytes)
            .map_err(unavailable)?;
        require(
            sha(&bytes) == expected && bytes.len() as u64 == meta.len(),
            "Changed enrolled configuration",
        )?;
        let mut config: Self = serde_json::from_value(lab_core::decode_record_json(&bytes)?)
            .map_err(|_| invalid("Invalid ORDER config"))?;
        require(
            config.schema == "catechism-order-start-config/1"
                && config.sender_pid > 0
                && config.sender_inode > 0
                && config.sender_socket.is_absolute(),
            "Invalid sender enrollment",
        )?;
        config.selection.validate()?;
        lab_core::validate_digest(&config.create_request_sha256)?;
        require(
            (1..=4 * 1024 * 1024).contains(&config.create_request_bytes),
            "Native create bytes out of range",
        )?;
        config.pin = expected.into();
        Ok(config)
    }
    pub fn generation(&self) -> &str {
        &self.selection.generation
    }
    pub fn document(&self, store: &Store) -> Result<Value, LabError> {
        let command = self.command(store)?;
        Ok(
            json!({"schema":"catechism-order-start-enrollment/1","configuration_sha256":self.pin,
            "selection_sha256":digest(&json!(&self.selection))?,"create_request_sha256":self.create_request_sha256,
            "create_request_bytes":self.create_request_bytes,"selection":self.selection,"command":command}),
        )
    }
    pub fn command(&self, store: &Store) -> Result<Envelope, LabError> {
        let s = &self.selection;
        s.validate_enrolled(&crate::SqlReader(&store.connection))?;
        let orig = store.order_consumption(&s.session_id, &s.investigation_id, &s.item_id)?;
        let supervised = digest(&json!(["catechism-supervised-order-claim/1", s.item_id]))?;
        require(
            store.info()?.generation == s.generation
                && orig["consume_id"] == format!("order-consume-{}", &supervised[..32]),
            "Different ORDER consume or authority",
        )?;
        let claim = store.order_event(&id("order-claim", &[&s.item_id])?)?;
        require(
            claim.command.command_type == "attempt.claim"
                && claim.command.payload
                    == json!({"attempt_id":s.attempt_id,"worker_id":s.worker_id})
                && claim.outcome["status"] == "dispatching"
                && claim.outcome["attempt_id"] == s.attempt_id
                && claim.outcome["worker_id"] == s.worker_id,
            "Original ORDER worker claim differs",
        )?;
        let mut guards = claim.command.preconditions;
        let mut command = s.command(
            &self.create_request_sha256,
            self.create_request_bytes,
            guards.clone(),
        )?;
        if store.receipt(&command.command_id)?.is_some() {
            let original = store.order_event(&command.command_id)?.command;
            require(
                original.command_type == command.command_type
                    && original.payload == command.payload
                    && command
                        .preconditions
                        .iter()
                        .all(|(k, v)| original.preconditions.get(k) == Some(v)),
                "Retained ORDER start differs",
            )?;
            return Ok(original);
        }
        if let Some(pointer) = store.entity("operating_policy_current:active")? {
            guards.insert(pointer.key, pointer.version);
            guards.insert(format!("operating_policy_use:{}", s.attempt_id), 0);
            command = s.command(
                &self.create_request_sha256,
                self.create_request_bytes,
                guards,
            )?;
        }
        Ok(command)
    }
    pub fn connect(&self) -> Result<Peer, LabError> {
        let socket = &self.sender_socket;
        require(
            socket.canonicalize().map_err(unavailable)? == *socket,
            "Changed sender socket path",
        )?;
        let parent = fs::metadata(
            socket
                .parent()
                .ok_or_else(|| invalid("Missing sender directory"))?,
        )
        .map_err(unavailable)?;
        let pinned = || -> Result<(), LabError> {
            let m = fs::symlink_metadata(socket).map_err(unavailable)?;
            require(
                parent.is_dir()
                    && parent.mode() & 0o022 == 0
                    && (parent.uid() == 0 || parent.uid() == self.sender_uid)
                    && m.file_type().is_socket()
                    && m.uid() == self.sender_uid
                    && m.dev() == self.sender_device
                    && m.ino() == self.sender_inode,
                "Enrolled private peer path changed",
            )
        };
        pinned()?;
        let stream = UnixStream::connect(socket).map_err(unavailable)?;
        let (pid, uid, gid) = peer_identity(&stream)?;
        require(
            (pid, uid, gid) == (self.sender_pid, self.sender_uid, self.sender_gid),
            "Different enrolled sender process",
        )?;
        pinned()?;
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(unavailable)?;
        Ok(Peer {
            stream,
            config_sha256: self.pin.clone(),
        })
    }

    /// Check current grants and original physical receipt heads. Artifact bytes are independently
    /// verified outside the writer using the captured immutable artifact identity.
    pub fn cold_artifact(
        &self,
        store: &Store,
        command: &Envelope,
    ) -> Result<(String, u64), LabError> {
        require(
            self.command(store)? == *command,
            "Different enrolled start command",
        )?;
        let s = &self.selection;
        let w = &self.calibration_witness;
        let source = field(w, "calibration_investigation_id")?;
        let source_attempt = field(w, "attempt_id")?;
        let accepted = id(
            "accept-qualified-order-v2",
            &[
                &s.generation,
                &s.investigation_id,
                &s.plan_sha256,
                &digest(w)?,
            ],
        )?;
        let ac = store.order_event(&accepted)?;
        let gid = id("mounted-originals", &[source, source_attempt])?;
        require(
            w["schema"] == "catechism-mounted-calibrated-order-selection/1"
                && w["generation"] == s.generation
                && w["session_id"] == s.session_id
                && w["order_investigation_id"] == s.investigation_id
                && source != s.investigation_id
                && w["order_plan_sha256"] == s.plan_sha256
                && w["evidence"]["grant_id"] == gid
                && w["evidence"]["grant_version"] == 1
                && ac.command.command_type == "plan.accept"
                && ac.command.payload["investigation_id"] == s.investigation_id
                && ac.command.payload["plan_sha256"] == s.plan_sha256
                && ac.outcome["entity_key"] == format!("investigation:{}", s.investigation_id)
                && ac
                    .command
                    .preconditions
                    .get(&format!("scientific_grant:{gid}"))
                    == Some(&1)
                && command
                    .preconditions
                    .get(&format!("scientific_grant:{gid}"))
                    == Some(&1),
            "Missing accepted mounted scientific witness",
        )?;
        let grants = store.episode_evidence(&s.generation, &s.session_id, source, &gid, 1)?;
        require(
            grants.active
                && grants.provider_disclosure == Some(false)
                && w["evidence"]["sha256"] == grants.artifact_sha256
                && (1..=9 * 1024 * 1024).contains(&grants.size_bytes),
            "Mounted scientific input unavailable",
        )?;
        let mut prior = 0;
        for (role, receipt_key, pin_key) in [
            ("verify", "cold_collection", "cold_report_sha256"),
            ("calibrate", "collection", "result_sha256"),
        ] {
            let fragment = &w[receipt_key];
            let cid = field(fragment, "command_id")?;
            let end = store
                .receipt(cid)?
                .ok_or_else(|| invalid("Missing mounted collection receipt"))?;
            let collection = store
                .entity(&format!("qwen_mounted_collection:{cid}"))?
                .ok_or_else(|| invalid("Missing native mounted collection"))?;
            let c = collection.data;
            let attempt = field(&c, "attempt_id")?;
            let start = store
                .receipt(field(&c, "consumption_command_id")?)?
                .ok_or_else(|| invalid("Missing mounted start receipt"))?;
            require(
                fragment
                    == &json!({"command_id":end.command_id,"sequence":end.sequence,"head":end.head})
                    && c["schema"] == "catechism-qwen-mounted-collection/1"
                    && collection.kind == "qwen_mounted_collection"
                    && collection.version == 1
                    && c["role"] == role
                    && c["investigation_id"] == source
                    && c["exit_code"] == 0
                    && c["collection_id"] == cid
                    && cid == lab_core::calibration_collection::collection_id(attempt)?
                    && c["provider_terminal"].is_null()
                    && c["outputs"]["result"]["sha256"] == w[pin_key]
                    && end.outcome["result_sha256"] == w[pin_key]
                    && start.outcome["status"] == "start_consumed"
                    && start.outcome["attempt_id"] == attempt
                    && end.outcome["attempt_id"] == attempt
                    && end.outcome["execution_id"] == c["execution_id"]
                    && end.outcome["capacity_released"] == true
                    && end.outcome["collection_id"] == cid
                    && prior < start.sequence
                    && start.sequence < end.sequence
                    && end.sequence < ac.sequence
                    && (role != "calibrate"
                        || (attempt == source_attempt && c["execution_id"] == w["execution_id"])),
                "Different mounted worker, output or original receipt order",
            )?;
            prior = end.sequence;
        }
        let (_, e) =
            lab_core::execution::execution(&crate::SqlReader(&store.connection), &s.execution_id)?;
        require(
            e.investigation_id.as_deref() == Some(s.investigation_id.as_str())
                && e.scope_id == s.scope_id
                && e.scope_sha256 == s.scope_sha256
                && e.plan_sha256 == s.plan_sha256
                && e.request_sha256 == s.request_sha256
                && e.current_attempt_id == s.attempt_id
                && e.resource_class == lab_core::execution::ResourceClass::Cpu
                && e.reservation_nano_usd.get() == s.maximum_nano_usd as i64
                && !e.hard_conflict
                && e.provisioning.is_none()
                && e.admin_registry.is_none(),
            "Original ORDER funded execution differs",
        )?;
        for role in ["specification", "instrument", "request"] {
            let grant = id(&format!("order-{role}-grant"), &[&s.item_id])?;
            let g = store.episode_evidence(
                &s.generation,
                &s.session_id,
                &s.investigation_id,
                &grant,
                1,
            )?;
            let expected = match role {
                "request" => &e.request_sha256,
                "instrument" => &e.instrument_sha256,
                _ => &e.specification_sha256,
            };
            require(
                command
                    .preconditions
                    .get(&format!("scientific_grant:{grant}"))
                    == Some(&1)
                    && g.active
                    && &g.artifact_sha256 == expected
                    && (role != "request" || g.size_bytes == s.request_bytes),
                "Changed ORDER scientific grant",
            )?;
        }
        Ok((grants.artifact_sha256, grants.size_bytes))
    }

    pub fn verify_originals(&self, packet: &[u8], request: &[u8]) -> Result<(), LabError> {
        let s = &self.selection;
        let w = &self.calibration_witness;
        let p: Value = serde_json::from_slice(packet)
            .map_err(|_| invalid("Invalid retained mounted originals"))?;
        let pair = &p["pair"];
        let cold = &p["verify"];
        require(
            sha(packet) == w["evidence"]["sha256"]
                && p["schema"] == "catechism-mounted-scientific-originals/1"
                && pair["schema"] == "catechism-qwen-mounted-pair/1"
                && pair["volume_id"] == s.volume_id
                && pair["generation"] == s.generation
                && pair["investigation_id"] == w["calibration_investigation_id"]
                && cold["volume_id"] == s.volume_id
                && cold["schema"] == "catechism-qwen-mounted-assets/1"
                && cold["role"] == "verify"
                && cold["verified_files"] == 9
                && cold["manifest_sha256"] == lab_core::catechism_order::MANIFEST
                && cold["size_bytes"] == 15238339496_u64
                && cold["read_only"] == true
                && digest(&cold["files"])? == lab_core::catechism_order::FILE_ROWS
                && digest(cold)? == w["cold_report_sha256"],
            "Different cold-verified model volume or original files",
        )?;
        for (role, key) in [("verify", "cold_collection"), ("calibrate", "collection")] {
            let tag = digest(
                &json!({"schema":"catechism-qwen-mounted-job/1","pair_sha256":digest(pair)?,"role":role}),
            )?;
            let attempt = format!("attempt_{tag}");
            require(
                w[key]["command_id"] == lab_core::calibration_collection::collection_id(&attempt)?
                    && (role != "calibrate" || w["attempt_id"] == attempt),
                "Collection belongs to another mounted volume pair",
            )?;
        }
        let req = lab_core::decode_artifact_record_json_v1(request)?;
        require(
            request.len() as u64 == s.request_bytes
                && sha(request) == s.request_sha256
                && req["schema"] == lab_core::catechism_order::REQUEST_SCHEMA
                && req["model"]["system"] == "Linux"
                && req["model"]["decoder"] == "kv-cache-v1"
                && req["model"]["parent_model_id"] == w["model_id"]
                && digest(&req["model"])? == w["model_selection_sha256"]
                && req["limits"]["memory_mib"]
                    .as_u64()
                    .is_some_and(|x| x > 0 && x <= s.memory_mib)
                && req["limits"]["timeout_seconds"]
                    .as_u64()
                    .is_some_and(|x| x > 0 && x <= s.sandbox_timeout_seconds),
            "Registered numerical request differs from its calibrated model or resource envelope",
        )
    }
    pub(crate) fn handoff(
        &self,
        peer: Peer,
        inv: StartInvocation,
        command: Envelope,
        receipt: &Receipt,
        deadline: Instant,
    ) -> Result<Handoff, LabError> {
        let s = &self.selection;
        let t = &inv.ticket;
        require(
            peer.config_sha256 == self.pin
                && t.authority_generation == s.generation
                && t.attempt_id == s.attempt_id
                && t.worker_id == s.worker_id
                && t.execution.data["execution_id"] == s.execution_id
                && t.consumption_command_id == command.command_id
                && t.consumption_command_id == receipt.command_id
                && t.consumption_sequence == receipt.sequence
                && receipt.request_hash == lab_core::request_hash(&command)?
                && sha(&inv.request_bytes) == s.request_sha256,
            "Committed ORDER start differs from installed peer",
        )?;
        let frame = json!({"schema":"catechism-order-sender-handoff/1","selection":s,"selection_sha256":digest(&json!(s))?,
            "create_request_sha256":self.create_request_sha256,"create_request_bytes":self.create_request_bytes,"command":command,
            "consume_receipt":receipt,"request_b64":STANDARD.encode(&inv.request_bytes)});
        Ok(Handoff {
            peer,
            bytes: lab_core::canonical_artifact_record_bytes_v1(&frame)?,
            deadline,
        })
    }
    pub fn pin(&self) -> &str {
        &self.pin
    }
}
impl Peer {
    pub(crate) fn matches(&self, pin: &str) -> bool {
        self.config_sha256 == pin
    }
}
impl Handoff {
    /// This move-only value owns the already authenticated socket. No receipt constructor exists.
    pub fn send(mut self) -> Result<(), LabError> {
        require(
            Instant::now() < self.deadline,
            "Original ORDER start expired before sender handoff",
        )?;
        let size = (self.bytes.len() as u32).to_be_bytes();
        self.peer.stream.write_all(&size).map_err(unavailable)?;
        self.peer
            .stream
            .write_all(&self.bytes)
            .map_err(unavailable)?;
        self.peer
            .stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(unavailable)
    }
}

impl Store {
    fn order_event(&self, cid: &str) -> Result<Event, LabError> {
        let receipt = self
            .receipt(cid)?
            .ok_or_else(|| invalid("Missing original ORDER command"))?;
        let raw: String = self
            .connection
            .query_row(
                "SELECT event_json FROM events WHERE command_id=?1",
                [cid],
                |row| row.get(0),
            )
            .map_err(crate::storage)?;
        let event: Event = serde_json::from_str(&raw).map_err(crate::storage)?;
        require(
            event.generation == self.info()?.generation
                && event.sequence == receipt.sequence
                && event.command.command_id == cid
                && event.request_hash == receipt.request_hash
                && lab_core::request_hash(&event.command)? == receipt.request_hash
                && crate::event_hash(raw.as_bytes()) == receipt.head
                && event.outcome == receipt.outcome,
            "Original command binding differs",
        )?;
        Ok(event)
    }
}

#[cfg(target_os = "linux")]
fn peer_identity(stream: &UnixStream) -> Result<(i32, u32, u32), LabError> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of_val(&cred) as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    require(
        rc == 0 && size as usize == std::mem::size_of_val(&cred),
        "Sender peer identity unavailable",
    )?;
    Ok((cred.pid, cred.uid, cred.gid))
}
#[cfg(target_os = "macos")]
fn peer_identity(stream: &UnixStream) -> Result<(i32, u32, u32), LabError> {
    let fd = stream.as_raw_fd();
    let (mut uid, mut gid, mut pid) = (0, 0, 0_i32);
    let mut size = std::mem::size_of_val(&pid) as libc::socklen_t;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    let got = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            libc::LOCAL_PEERPID,
            (&mut pid as *mut i32).cast(),
            &mut size,
        )
    };
    require(
        rc == 0 && got == 0 && size as usize == std::mem::size_of_val(&pid),
        "Sender peer identity unavailable",
    )?;
    Ok((pid, uid, gid))
}
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn peer_identity(_: &UnixStream) -> Result<(i32, u32, u32), LabError> {
    Err(invalid("Platform cannot authenticate enrolled Unix peer"))
}
