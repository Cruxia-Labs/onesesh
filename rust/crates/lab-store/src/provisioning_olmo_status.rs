//! One private status stream tied to the original image acknowledgement and the
//! final verified cursor. Only the first committed consume can release a cursor.
use super::*;
use crate::sandbox::stdout::{field, Field};
use lab_core::{olmo_import_status as status, Entity, Envelope, StateReader, Transition};
use rusqlite::Connection;

#[path = "provisioning_olmo_archive.rs"]
pub mod archive;
#[path = "provisioning_olmo_cpu.rs"]
pub mod cpu;

const ORIGINAL_MANIFEST: &str = "0d92e0874d88f2bd4e26519ef7a3c4383efcc4a46d5dca073e5103274a1f8666";
const LAST_MANIFEST: &str = "82744deb1e17dbf916080641b488de03c36c18729510f83afcdae11ee58c97ef";
const ACK: &str = "597e4da2a1e6020372c047377a90bdc0c95a5f5fc6e1eb6f539f888e038f5511";
const ORIGINAL_RESULT: &str = "9763d6ca43da504a194e8c710d188822ac72e7fb8e4702b7a467b7be9824858f";
const LAST_RESULT: &str = "6857bfc645f65ebda95d42371ca338dc5d4b2596f53ded60557e6a3a6c345013";
const ROOT: &str = "/var/lib/research-lab-olmo-image-status";
const CHUNK: usize = 256 * 1024;
const STREAM: usize = 8 * 1024 * 1024;
fn no() -> LabError {
    refused("original-linked OLMo image status evidence differs")
}
fn require(yes: bool) -> Result<(), LabError> {
    if yes {
        Ok(())
    } else {
        Err(no())
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct StatusHandoff {
    schema: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    consumption_head: String,
    original_observation_id: String,
    last_read_observation_id: String,
    image_id: String,
    last_entry_id: String,
    collector_sha256: String,
}
#[derive(Serialize)]
pub struct StatusResponse {
    pub receipt: crate::Receipt,
    pub fresh_handoff: Option<StatusHandoff>,
}

struct Anchors {
    cursor: String,
    image_request: RawObject,
    token: Vec<u8>,
}
impl Anchors {
    fn handoff(&self, receipt: &crate::Receipt) -> Result<StatusHandoff, LabError> {
        require(receipt.command_id == status::CONSUME_ID && receipt.sequence == 1378)?;
        lab_core::validate_digest(&receipt.head)?;
        Ok(StatusHandoff {
            schema: "olmo-image-status-handoff/1".into(),
            consumption_command_id: receipt.command_id.clone(),
            consumption_sequence: receipt.sequence,
            consumption_head: receipt.head.clone(),
            original_observation_id: status::ORIGINAL.into(),
            last_read_observation_id: status::LAST.into(),
            image_id: status::IMAGE.into(),
            last_entry_id: self.cursor.clone(),
            collector_sha256: status::collector_sha256(),
        })
    }
}

fn checked_stage(
    arcs: &ArchiveStore,
    r: &impl StateReader,
    id: &str,
    manifest_sha: &str,
    result_sha: &str,
    last: &str,
) -> Result<PrivateResult, LabError> {
    let o = core::observation(r, id)?;
    require(
        o.receipt.sha256 == manifest_sha
            && o.outcome == core::Outcome::Uncertain
            && o.execution_id == status::EXECUTION
            && o.attempt_id == status::ATTEMPT,
    )?;
    let m: ReceiptManifest = decode(&exact(arcs, &o.receipt, CONTROL)?, CONTROL)?;
    let s: SourceOriginal = decode(&exact(arcs, &m.source, STREAM)?, STREAM)?;
    let sc: SidecarConfig = decode(&s.sidecar_config.bytes(PACKAGE)?, PACKAGE)?;
    let pin = m.result.as_ref().ok_or_else(no)?;
    require(
        sc.rpc.olmo_registry()
            && pin.sha256 == result_sha
            && m.context.execution_id == status::EXECUTION
            && m.context.attempt_id == status::ATTEMPT
            && m.context.consumption_command_id == o.consumption_command_id
            && m.context.request_sha256 == o.request_sha256
            && m.outcome == o.outcome,
    )?;
    retained_phase_sequence(arcs, &m, &s, &sc, last)?;
    let result: PrivateResult = decode(&exact(arcs, pin, RESULT)?, RESULT)?;
    require(
        !result.terminal
            && result.outcome == "uncertain"
            && encode(&result.private_original.context)? == encode(&m.context)?,
    )?;
    identity_originals(&result.private_original, &sc.rpc)?;
    Ok(result)
}

fn one<'a>(mut b: &'a [u8], n: u64) -> Result<Option<Field<'a>>, LabError> {
    let mut out = None;
    while !b.is_empty() {
        let (k, v) = field(&mut b)?;
        if k == n {
            require(out.is_none())?;
            out = Some(v);
        }
    }
    Ok(out)
}
fn bytes(b: &[u8], n: u64) -> Result<&[u8], LabError> {
    match one(b, n)? {
        None => Ok(&[]),
        Some(Field::Bytes(v)) => Ok(v),
        _ => Err(no()),
    }
}
fn number(b: &[u8], n: u64) -> Result<u64, LabError> {
    match one(b, n)? {
        None => Ok(0),
        Some(Field::Int(v)) => Ok(v),
        _ => Err(no()),
    }
}
fn identity(b: &[u8]) -> Result<(&[u8], &[u8], &[u8]), LabError> {
    let val = (bytes(b, 1)?, bytes(b, 2)?, bytes(b, 3)?);
    require(!val.0.is_empty() && !val.1.is_empty() && !val.2.is_empty())?;
    Ok(val)
}
fn join_request(image: &str, cursor: &str, finished_logs: bool) -> Vec<u8> {
    join_with_timeout(image, cursor, finished_logs, 55.0)
}
fn join_with_timeout(image: &str, cursor: &str, finished_logs: bool, timeout: f32) -> Vec<u8> {
    // Both selectors are verified fixed, short ASCII strings.
    let mut out = vec![10, image.len() as u8];
    out.extend(image.as_bytes());
    out.push(21);
    out.extend(timeout.to_le_bytes());
    if !cursor.is_empty() {
        out.extend([26, cursor.len() as u8]);
        out.extend(cursor.as_bytes());
    }
    if finished_logs {
        out.extend([32, 1]);
    }
    out
}

fn anchors(r: &impl StateReader, arcs: &ArchiveStore) -> Result<Anchors, LabError> {
    let orig = checked_stage(
        arcs,
        r,
        status::ORIGINAL,
        ORIGINAL_MANIFEST,
        ORIGINAL_RESULT,
        "invoke",
    )?;
    let last = checked_stage(arcs, r, status::LAST, LAST_MANIFEST, LAST_RESULT, "observe")?;
    let (Stage::Unary(ack), Stage::Unary(token), Stage::Stream(s)) = (
        &orig.private_original.operation,
        &orig.private_original.token_info,
        &last.private_original.operation,
    ) else {
        return Err(no());
    };
    let ack_raw = ack.response.as_ref().ok_or_else(no)?.bytes(PACKAGE)?;
    require(
        orig.state == "image_accepted"
            && orig.object_id.as_deref() == Some(status::IMAGE)
            && orig.provider_status == Some(0)
            && ack.rpc_entered
            && ack.method == "ImageGetOrCreate"
            && hash(&ack_raw) == ACK
            && bytes(&ack_raw, 1)? == status::IMAGE.as_bytes()
            && number(bytes(&ack_raw, 2)?, 1)? == 0
            && s.rpc_entered
            && s.method == "ImageJoinStreaming"
            && !s.stream_complete
            && !s.eof_observed
            && s.responses.len() == 64
            && s.provider_status.is_none()
            && s.request.bytes(CONTROL)? == join_request(status::IMAGE, "", true),
    )?;
    let mut cursor = Vec::new();
    for frame in &s.responses {
        let raw = frame.bytes(STREAM)?;
        require(number(bytes(&raw, 1)?, 1)? == 0 && number(&raw, 4)? == 0)?;
        let value = bytes(&raw, 3)?;
        if !value.is_empty() {
            cursor = value.to_vec();
        }
    }
    require(
        hash(&cursor) == status::CURSOR_SHA256
            && s.last_entry_id.as_deref().map(str::as_bytes) == Some(cursor.as_slice()),
    )?;
    let token = token.response.as_ref().ok_or_else(no)?.bytes(PACKAGE)?;
    identity(&token)?;
    Ok(Anchors {
        image_request: ack.request.clone(),
        cursor: String::from_utf8(cursor).map_err(|_| no())?,
        token,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Collected {
    schema: String,
    handoff: StatusHandoff,
    sdk_version: String,
    proto_sha256: String,
    token_info: Stage,
    operation: Stage,
    completed: bool,
}

fn classify(
    raw: &[u8],
    handoff: &StatusHandoff,
    old_token: &[u8],
) -> Result<(core::Outcome, usize), LabError> {
    require(!raw.is_empty() && raw.len() <= RESULT)?;
    let c: Collected = serde_json::from_slice(raw).map_err(|_| no())?;
    require(
        c.schema == "olmo-image-status-capture/1"
            && c.handoff == *handoff
            && c.sdk_version == "1.4.2"
            && c.proto_sha256 == PROTO,
    )?;
    let Stage::Unary(token) = c.token_info else {
        require(
            !c.completed
                && matches!(c.token_info, Stage::Empty(_))
                && matches!(c.operation, Stage::Empty(_)),
        )?;
        return Ok((core::Outcome::Uncertain, 0));
    };
    require(token.method == "TokenInfoGet" && token.request.bytes(0)?.is_empty())?;
    let Some(response) = token.response else {
        require(!c.completed && matches!(c.operation, Stage::Empty(_)))?;
        return Ok((core::Outcome::Uncertain, 0));
    };
    let new_token = response.bytes(PACKAGE)?;
    require(token.rpc_entered && identity(&new_token)? == identity(old_token)?)?;
    let Stage::Stream(s) = c.operation else {
        require(!c.completed && matches!(c.operation, Stage::Empty(_)))?;
        return Ok((core::Outcome::Uncertain, 0));
    };
    require(
        s.method == "ImageJoinStreaming"
            && s.request.bytes(CONTROL)?
                == join_request(status::IMAGE, &handoff.last_entry_id, false)
            && s.responses.len() <= 64
            && (s.rpc_entered || (!s.stream_complete && s.responses.is_empty()))
            && (!c.completed || s.stream_complete),
    )?;
    let mut terminal = None;
    let mut total = 0;
    let mut eof = false;
    let mut cursor = Vec::new();
    for f in &s.responses {
        let b = f.bytes(STREAM - total)?;
        total += b.len();
        let result = bytes(&b, 1)?;
        let n = number(result, 1)?;
        let entry = bytes(&b, 3)?;
        require(entry.len() <= 256)?;
        if !entry.is_empty() {
            cursor = entry.to_vec();
        }
        let e = number(&b, 4)?;
        require(e <= 1)?;
        eof |= e == 1;
        if n != 0 {
            require(matches!(n, 1..=4) && (n != 1 || bytes(bytes(&b, 5)?, 5)? == b"2025.06"))?;
            if let Some((_, prev)) = &terminal {
                require(prev == result)?;
            }
            terminal = Some((n, result.to_vec()));
        }
    }
    // A timeout can interrupt the Python collector between retaining a raw frame
    // and updating its derived summaries. Such a transcript cannot complete.
    if !c.completed {
        return Ok((core::Outcome::Uncertain, s.responses.len()));
    }
    require(
        s.rpc_entered
            && s.eof_observed == eof
            && s.last_entry_id.as_deref().unwrap_or("").as_bytes() == cursor
            && s.provider_status.map(u64::from) == terminal.as_ref().map(|(n, _)| *n),
    )?;
    let outcome = match terminal {
        Some((1, _)) => core::Outcome::Completed,
        Some(_) => core::Outcome::Failed,
        None => core::Outcome::Uncertain,
    };
    Ok((outcome, s.responses.len()))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    schema: String,
    result: ObjectRef,
    chunks: Vec<ObjectRef>,
}
fn store_original(raw: &[u8], archives: &ArchiveStore) -> Result<ObjectRef, LabError> {
    require(!raw.is_empty() && raw.len() <= RESULT)?;
    let chunks = raw
        .chunks(CHUNK)
        .map(|chunk| retain(archives, chunk))
        .collect::<Result<_, _>>()?;
    retain(
        archives,
        &encode(&Stored {
            schema: "olmo-image-status-private-original/1".into(),
            result: ObjectRef {
                sha256: hash(raw),
                size_bytes: raw.len() as u64,
            },
            chunks,
        })?,
    )
}
fn reopen(archives: &ArchiveStore, proof: &ObjectRef, result: &str) -> Result<Vec<u8>, LabError> {
    let stored: Stored = decode(&exact(archives, proof, CONTROL)?, CONTROL)?;
    let len = usize::try_from(stored.result.size_bytes).map_err(|_| no())?;
    require(
        stored.schema == "olmo-image-status-private-original/1"
            && stored.result.sha256 == result
            && len > 0
            && len <= RESULT
            && stored.chunks.len() == len.div_ceil(CHUNK),
    )?;
    let mut out = Vec::with_capacity(len);
    for part in &stored.chunks {
        require(part.size_bytes == (len - out.len()).min(CHUNK) as u64)?;
        out.extend(exact(archives, part, CHUNK)?);
    }
    require(hash(&out) == result)?;
    Ok(out)
}
fn original_ref(raw: &[u8]) -> Result<ObjectRef, LabError> {
    let stored = Stored {
        schema: "olmo-image-status-private-original/1".into(),
        result: ObjectRef { sha256: hash(raw), size_bytes: raw.len() as u64 },
        chunks: raw.chunks(CHUNK).map(|part| ObjectRef { sha256: hash(part), size_bytes: part.len() as u64 }).collect(),
    };
    let encoded = encode(&stored)?;
    Ok(ObjectRef { sha256: hash(&encoded), size_bytes: encoded.len() as u64 })
}
fn capture_file() -> Result<Vec<u8>, LabError> {
    capture_under(ROOT)
}
fn capture_under(root: &str) -> Result<Vec<u8>, LabError> {
    let dir = fs::symlink_metadata(root).map_err(storage)?;
    require(dir.is_dir() && dir.uid() == 0 && dir.gid() == 11001 && dir.mode() & 0o7777 == 0o750)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(Path::new(root).join("capture.json"))
        .map_err(storage)?;
    let check = |m: &fs::Metadata| {
        m.is_file()
            && m.uid() == 0
            && m.gid() == 11001
            && m.mode() & 0o7777 == 0o440
            && m.nlink() == 1
            && m.len() > 0
            && m.len() <= RESULT as u64
    };
    let m = f.metadata().map_err(storage)?;
    require(check(&m))?;
    let mut raw = Vec::with_capacity(m.len() as usize);
    (&mut f)
        .take(RESULT as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(storage)?;
    let after = f.metadata().map_err(storage)?;
    require(
        check(&after)
            && raw.len() as u64 == m.len()
            && after.len() == m.len()
            && (m.ctime(), m.ctime_nsec()) == (after.ctime(), after.ctime_nsec()),
    )?;
    Ok(raw)
}

fn consumption(conn: &Connection) -> Result<crate::Receipt, LabError> {
    crate::read_receipt(conn, status::CONSUME_ID)?.ok_or_else(no)
}
fn checked_observation(
    arcs: &ArchiveStore,
    conn: &Connection,
    a: &Anchors,
    o: &status::StatusObservation,
) -> Result<usize, LabError> {
    require(o.observation_id == status::OBSERVATION)?;
    let raw = reopen(arcs, &o.receipt, &o.result_sha256)?;
    let (outcome, frames) = classify(&raw, &a.handoff(&consumption(conn)?)?, &a.token)?;
    require(outcome == o.outcome)?;
    Ok(frames)
}
pub(super) fn terminal_frames(store: &Store) -> Result<usize, LabError> {
    let r = SqlReader(&store.connection);
    let o = status::current(&r)?
        .and_then(|d| d.observation)
        .ok_or_else(no)?;
    require(o.outcome == core::Outcome::Completed)?;
    let a = anchors(&r, &store.private_archives)?;
    checked_observation(&store.private_archives, &store.connection, &a, &o)
}

pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    arcs: &ArchiveStore,
    conn: &Connection,
    writes: &[Entity],
) -> Result<Transition, LabError> {
    let a = anchors(r, arcs)?;
    let evidence = if c.command_type == status::CONSUME {
        status::Evidence::Consume
    } else {
        let row = writes
            .iter()
            .find(|w| w.key == status::KEY)
            .ok_or_else(no)?;
        let data: status::Data = serde_json::from_value(row.data.clone()).map_err(storage)?;
        let o = data.observation.ok_or_else(no)?;
        let q: status::Observe = serde_json::from_value(c.payload.clone()).map_err(storage)?;
        require(o.result_sha256 == q.result_sha256)?;
        checked_observation(arcs, conn, &a, &o)?;
        status::Evidence::Observe {
            outcome: o.outcome,
            receipt: o.receipt,
        }
    };
    status::transition(c, r, &evidence)
}

impl Store {
    pub fn supervised_olmo_import_status(
        &mut self,
        c: &Envelope,
    ) -> Result<StatusResponse, LabError> {
        lab_core::validate_envelope(c)?;
        status::validate(c)?;
        if let Some(receipt) = self.receipt(&c.command_id)? {
            require(receipt.request_hash == lab_core::request_hash(c)?)?;
            return Ok(StatusResponse {
                receipt,
                fresh_handoff: None,
            });
        }
        let r = SqlReader(&self.connection);
        let a = anchors(&r, &self.private_archives)?;
        let evidence = if c.command_type == status::CONSUME {
            status::Evidence::Consume
        } else {
            let q: status::Observe = serde_json::from_value(c.payload.clone()).map_err(storage)?;
            let h = a.handoff(&consumption(&self.connection)?)?;
            let raw = capture_file()?;
            require(hash(&raw) == q.result_sha256)?;
            let (outcome, _) = classify(&raw, &h, &a.token)?;
            let receipt = original_ref(&raw)?;
            let evidence = status::Evidence::Observe {
                outcome,
                receipt: receipt.clone(),
            };
            // Reject stale commands before adding any content to private storage.
            require(c.expected_head.as_ref() == Some(&self.info()?.head))?;
            status::transition(c, &r, &evidence)?;
            require(store_original(&raw, &self.private_archives)? == receipt)?;
            evidence
        };
        let (receipt, fresh) = self.commit_bound_model(
            c,
            None,
            None,
            Some(&ex::Evidence::OlmoImageStatus(evidence)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        let fresh_handoff = if fresh && c.command_type == status::CONSUME {
            Some(a.handoff(&receipt)?)
        } else {
            None
        };
        Ok(StatusResponse {
            receipt,
            fresh_handoff,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn handoff() -> StatusHandoff {
        StatusHandoff {
            schema: "olmo-image-status-handoff/1".into(),
            consumption_command_id: status::CONSUME_ID.into(),
            consumption_sequence: 1378,
            consumption_head: "a".repeat(64),
            original_observation_id: status::ORIGINAL.into(),
            last_read_observation_id: status::LAST.into(),
            image_id: status::IMAGE.into(),
            last_entry_id: "0000000000000-1".into(),
            collector_sha256: "b".repeat(64),
        }
    }
    fn object(b: &[u8]) -> Value {
        serde_json::to_value(RawObject::new(b)).unwrap()
    }
    fn fixture() -> (Value, StatusHandoff, Vec<u8>) {
        let h = handoff();
        let token = b"\x0a\x03tok\x12\x02ac\x1a\x04name".to_vec();
        let data = json!({"schema":"olmo-image-status-capture/1","handoff":h,"sdk_version":"1.4.2","proto_sha256":PROTO,"completed":true,
            "token_info":{"method":"TokenInfoGet","request":object(&[]),"response":object(&token),"rpc_entered":true},
            "operation":{"method":"ImageJoinStreaming","request":object(&join_request(status::IMAGE,&h.last_entry_id,false)),
            "responses":[object(b"\x0a\x02\x08\x01\x20\x01\x2a\x09\x2a\x072025.06")],"rpc_entered":true,"stream_complete":true,
            "eof_observed":true,"last_entry_id":"","provider_status":1}});
        (data, h, token)
    }
    #[test]
    fn verifies_terminal_bytes_with_same_client_and_cursor() {
        let (good, h, token) = fixture();
        let classify_value = |v: &Value| classify(&serde_json::to_vec(v).unwrap(), &h, &token);
        assert_eq!(
            classify_value(&good).unwrap(),
            (core::Outcome::Completed, 1)
        );
        for (name, v) in [
            (
                "builder",
                object(b"\x0a\x02\x08\x01\x20\x01\x2a\x09\x2a\x072022.02"),
            ),
            ("missing_terminal", object(b"\x20\x01")),
            (
                "duplicate_status",
                object(b"\x0a\x04\x08\x02\x08\x01\x20\x01"),
            ),
        ] {
            let mut wrong = good.clone();
            wrong["operation"]["responses"][0] = v;
            assert!(classify_value(&wrong).is_err(), "{name}");
        }
        let mut wrong = good.clone();
        wrong["operation"]["request"] = object(&join_request(status::IMAGE, "", true));
        assert!(classify_value(&wrong).is_err());
        let mut wrong = good.clone();
        wrong["handoff"]["consumption_head"] = json!("c".repeat(64));
        assert!(classify_value(&wrong).is_err());
        let mut wrong = good.clone();
        wrong["token_info"]["response"] = object(b"\x0a\x03bad\x12\x02ac\x1a\x04name");
        assert!(classify_value(&wrong).is_err());
        let mut partial = good.clone();
        partial["completed"] = json!(false);
        partial["operation"]["stream_complete"] = json!(false);
        assert_eq!(
            classify_value(&partial).unwrap().0,
            core::Outcome::Uncertain
        );
        let mut failed = good;
        failed["operation"]["provider_status"] = json!(2);
        failed["operation"]["responses"][0] = object(b"\x0a\x02\x08\x02\x20\x01");
        assert_eq!(classify_value(&failed).unwrap().0, core::Outcome::Failed);
    }
    #[test]
    fn archived_chunks_require_full_contiguous_original() {
        let tmp = tempfile::tempdir().unwrap();
        let archive = ArchiveStore::create(&tmp.path().join("private-archive")).unwrap();
        let raw = vec![37u8; CHUNK * 2 + 121];
        let proof = store_original(&raw, &archive).unwrap();
        assert_eq!(reopen(&archive, &proof, &hash(&raw)).unwrap(), raw);
        let mut stored: Stored =
            decode(&exact(&archive, &proof, CONTROL).unwrap(), CONTROL).unwrap();
        stored.chunks.pop();
        let bad = retain(&archive, &encode(&stored).unwrap()).unwrap();
        assert!(reopen(&archive, &bad, &hash(&raw)).is_err());
    }
    #[test]
    fn actual_python_collector_originals() {
        let good = include_bytes!("../tests/fixtures/olmo_status_generated_success.json");
        let failed = include_bytes!("../tests/fixtures/olmo_status_generated_failure.json");
        let c: Collected = serde_json::from_slice(good).unwrap();
        let Stage::Unary(token) = &c.token_info else {
            panic!("generated token original absent")
        };
        let t = token.response.as_ref().unwrap().bytes(PACKAGE).unwrap();
        assert_eq!(
            classify(good, &c.handoff, &t).unwrap(),
            (core::Outcome::Completed, 1)
        );
        assert_eq!(
            classify(failed, &c.handoff, &t).unwrap(),
            (core::Outcome::Failed, 1)
        );
    }
}
