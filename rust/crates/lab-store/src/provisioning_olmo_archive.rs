//! Original image build archive. Source bytes are available only to the fixed
//! collection handler. Replaying the decision opens the private archived bytes.
use super::*;
use lab_core::olmo_import_archive as archive;
use serde_json::{json, Value};

const JOURNAL: &str = "/var/lib/research-lab-olmo-image-archive";
const PRIOR_RESULT: &str = "d4c12c215c133ec65fd2b902b1c5acb9752f35c8aafe280c888dd49521102da8";
const PRIOR_RECEIPT: &str = "5184ee12097b85de83a8d867134249c8a9dd2a8cd87256435067b4e5c7812276";
const PAGES: usize = 4;
const FRAMES: usize = 4096;
const DEADLINE_MS: u64 = 300_000;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Handoff {
    schema: String,
    consumption_command_id: String,
    consumption_sequence: u64,
    consumption_head: String,
    original_observation_id: String,
    last_read_observation_id: String,
    prior_status_observation_id: String,
    image_id: String,
    last_entry_id: String,
    collector_sha256: String,
}
fn handoff(a: &Anchors, c: &crate::Receipt) -> Result<Handoff, LabError> {
    require(c.command_id == archive::CONSUME_ID && c.sequence == 1380)?;
    lab_core::validate_digest(&c.head)?;
    Ok(Handoff {
        schema: "olmo-image-archive-handoff/1".into(),
        consumption_command_id: c.command_id.clone(),
        consumption_sequence: c.sequence,
        consumption_head: c.head.clone(),
        original_observation_id: status::ORIGINAL.into(),
        last_read_observation_id: status::LAST.into(),
        prior_status_observation_id: status::OBSERVATION.into(),
        image_id: status::IMAGE.into(),
        last_entry_id: a.cursor.clone(),
        collector_sha256: archive::collector_sha256(),
    })
}
pub(super) fn original_anchors(
    r: &impl StateReader,
    arcs: &ArchiveStore,
    conn: &Connection,
) -> Result<Anchors, LabError> {
    let a = super::anchors(r, arcs)?;
    let o = status::current(r)?
        .and_then(|s| s.observation)
        .ok_or_else(no)?;
    let last = crate::read_receipt(conn, status::OBSERVE_ID)?.ok_or_else(no)?;
    require(
        last.sequence == 1379
            && last.head == archive::CLOSED_HEAD
            && o.outcome == core::Outcome::Uncertain
            && o.receipt.sha256 == PRIOR_RECEIPT
            && o.receipt.size_bytes == 261
            && o.result_sha256 == PRIOR_RESULT,
    )?;
    require(checked_observation(arcs, conn, &a, &o)? == 0)?;
    Ok(a)
}
fn retained_handoff(a: &Anchors, conn: &Connection) -> Result<Handoff, LabError> {
    handoff(
        a,
        &crate::read_receipt(conn, archive::CONSUME_ID)?.ok_or_else(no)?,
    )
}

#[derive(Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Stop {
    Terminal,
    NoProgress,
    PageLimit,
    ByteLimit,
    Deadline,
    TransportError,
    InvalidResponse,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    method: String,
    request: RawObject,
    responses: Vec<RawObject>,
    rpc_entered: bool,
    stream_complete: bool,
    explicit_eof: bool,
    input_cursor: String,
    last_cursor: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Capture {
    schema: String,
    handoff: Handoff,
    sdk_version: String,
    proto_sha256: String,
    token_info: Stage,
    pages: Vec<Page>,
    elapsed_ms: u64,
    stop_reason: Stop,
}
fn cursor(input: &str) -> Result<(u64, u64), LabError> {
    let (time, offset) = input.split_once('-').ok_or_else(no)?;
    require(
        !time.is_empty()
            && time.len() <= 17
            && !offset.is_empty()
            && offset.len() <= 8
            && time.bytes().all(|v| v.is_ascii_digit())
            && offset.bytes().all(|v| v.is_ascii_digit()),
    )?;
    Ok((
        time.parse().map_err(|_| no())?,
        offset.parse().map_err(|_| no())?,
    ))
}
fn bounded_object(obj: &RawObject, used: &mut usize) -> Result<Vec<u8>, LabError> {
    let remaining = STREAM
        .checked_sub(*used)
        .and_then(|n| n.checked_sub(5))
        .ok_or_else(no)?;
    let raw = obj.bytes(remaining)?;
    *used += raw.len() + 5;
    Ok(raw)
}
fn classify(
    raw: &[u8],
    h: &Handoff,
    original_token: &[u8],
) -> Result<(core::Outcome, usize), LabError> {
    require(!raw.is_empty() && raw.len() <= RESULT)?;
    let c: Capture = serde_json::from_slice(raw).map_err(|_| no())?;
    require(
        c.schema == "olmo-image-archive-capture/1"
            && c.handoff == *h
            && c.sdk_version == "1.4.2"
            && c.proto_sha256 == PROTO
            && c.pages.len() <= PAGES
            && (c.elapsed_ms <= DEADLINE_MS || c.stop_reason == Stop::Deadline),
    )?;
    let mut used = 0usize;
    let empty = || -> Result<(core::Outcome, usize), LabError> {
        require(
            c.pages.is_empty()
                && matches!(
                    c.stop_reason,
                    Stop::Deadline | Stop::ByteLimit | Stop::TransportError | Stop::InvalidResponse
                ),
        )?;
        Ok((core::Outcome::Uncertain, 0))
    };
    let Stage::Unary(t) = &c.token_info else {
        require(matches!(&c.token_info, Stage::Empty(_)))?;
        return empty();
    };
    require(t.method == "TokenInfoGet" && t.request.bytes(0)?.is_empty())?;
    let Some(reply) = &t.response else {
        return empty();
    };
    let token = bounded_object(reply, &mut used)?;
    if !t.rpc_entered || identity(&token).ok() != Some(identity(original_token)?) {
        return empty();
    }
    let mut last = h.last_entry_id.as_str().to_owned();
    let mut total_frames = 0;
    let mut terminal = None;
    let mut advanced = false;
    for (i, p) in c.pages.iter().enumerate() {
        require(
            p.method == "ImageJoinStreaming"
                && p.input_cursor == last
                && p.request.bytes(CONTROL)? == join_with_timeout(status::IMAGE, &last, true, 50.0)
                && p.responses.len() <= FRAMES
                && (p.rpc_entered || (p.responses.is_empty() && !p.stream_complete)),
        )?;
        let mut largest = cursor(&last)?;
        let previous = largest;
        let mut eof = false;
        for (j, obj) in p.responses.iter().enumerate() {
            let b = bounded_object(obj, &mut used)?;
            total_frames += 1;
            let result = bytes(&b, 1)?;
            let n = number(result, 1)?;
            let entry = bytes(&b, 3)?;
            if !entry.is_empty() {
                let text = std::str::from_utf8(entry).map_err(|_| no())?;
                let observed = cursor(text)?;
                if observed > largest {
                    largest = observed;
                    last = text.into();
                }
            }
            let e = number(&b, 4)?;
            require(e <= 1)?;
            eof |= e == 1;
            if n != 0 {
                require(
                    i + 1 == c.pages.len() && j + 1 == p.responses.len() && terminal.is_none(),
                )?;
                terminal = Some(if n == 1 && bytes(bytes(&b, 5)?, 5)? == b"2025.06" {
                    core::Outcome::Completed
                } else if matches!(n, 2..=4) {
                    core::Outcome::Failed
                } else {
                    core::Outcome::Uncertain
                });
            }
        }
        advanced = largest > previous;
        require(p.explicit_eof == eof && p.last_cursor == last)?;
        if i + 1 < c.pages.len() {
            require(
                advanced
                    && p.rpc_entered
                    && (p.stream_complete || p.responses.len() == FRAMES)
                    && terminal.is_none(),
            )?;
        }
    }
    let outcome = match c.stop_reason {
        Stop::Terminal => {
            require(!c.pages.is_empty() && c.elapsed_ms <= DEADLINE_MS)?;
            let o = terminal.ok_or_else(no)?;
            require(o != core::Outcome::Uncertain)?;
            o
        }
        Stop::NoProgress => {
            require(!c.pages.is_empty() && !advanced && terminal.is_none())?;
            core::Outcome::Uncertain
        }
        Stop::PageLimit => {
            require(c.pages.len() == PAGES && terminal.is_none())?;
            core::Outcome::Uncertain
        }
        _ => core::Outcome::Uncertain,
    };
    Ok((outcome, total_frames))
}

pub(super) fn checked(
    arcs: &ArchiveStore,
    conn: &Connection,
    a: &Anchors,
    o: &archive::StatusObservation,
) -> Result<usize, LabError> {
    require(o.observation_id == archive::OBSERVATION)?;
    let raw = reopen(arcs, &o.receipt, &o.result_sha256)?;
    let (outcome, frames) = classify(&raw, &retained_handoff(a, conn)?, &a.token)?;
    require(outcome == o.outcome)?;
    Ok(frames)
}
pub(crate) fn terminal_frames(store: &Store) -> Result<usize, LabError> {
    let r = SqlReader(&store.connection);
    let o = archive::current(&r)?
        .and_then(|d| d.observation)
        .ok_or_else(no)?;
    require(o.outcome == core::Outcome::Completed)?;
    let a = original_anchors(&r, &store.private_archives, &store.connection)?;
    checked(&store.private_archives, &store.connection, &a, &o)
}
pub(crate) fn replay(
    c: &Envelope,
    r: &impl StateReader,
    arcs: &ArchiveStore,
    conn: &Connection,
    writes: &[Entity],
) -> Result<Transition, LabError> {
    let a = original_anchors(r, arcs, conn)?;
    let evidence = if c.command_type == archive::CONSUME {
        archive::Evidence::Consume
    } else {
        let row = writes
            .iter()
            .find(|w| w.key == archive::KEY)
            .ok_or_else(no)?;
        let d: archive::Data = serde_json::from_value(row.data.clone()).map_err(storage)?;
        let o = d.observation.ok_or_else(no)?;
        let q: archive::Observe = serde_json::from_value(c.payload.clone()).map_err(storage)?;
        require(o.result_sha256 == q.result_sha256)?;
        checked(arcs, conn, &a, &o)?;
        archive::Evidence::Observe {
            outcome: o.outcome,
            receipt: o.receipt,
        }
    };
    archive::transition(c, r, &evidence)
}
impl Store {
    pub fn supervised_olmo_import_archive(&mut self, c: &Envelope) -> Result<Value, LabError> {
        lab_core::validate_envelope(c)?;
        archive::validate(c)?;
        if let Some(receipt) = self.receipt(&c.command_id)? {
            require(receipt.request_hash == lab_core::request_hash(c)?)?;
            return Ok(json!({"receipt":receipt,"fresh_handoff":null}));
        }
        require(c.expected_head.as_ref() == Some(&self.info()?.head))?;
        let r = SqlReader(&self.connection);
        let a = original_anchors(&r, &self.private_archives, &self.connection)?;
        let evidence = if c.command_type == archive::CONSUME {
            archive::Evidence::Consume
        } else {
            let q: archive::Observe = serde_json::from_value(c.payload.clone()).map_err(storage)?;
            let raw = capture_under(JOURNAL)?;
            require(hash(&raw) == q.result_sha256)?;
            let (outcome, _) = classify(&raw, &retained_handoff(&a, &self.connection)?, &a.token)?;
            let receipt = original_ref(&raw)?;
            let e = archive::Evidence::Observe {
                outcome,
                receipt: receipt.clone(),
            };
            archive::transition(c, &r, &e)?;
            require(store_original(&raw, &self.private_archives)? == receipt)?;
            e
        };
        let (receipt, fresh) = self.commit_bound_model(
            c,
            None,
            None,
            Some(&ex::Evidence::OlmoImageArchive(evidence)),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        )?;
        let fresh_handoff = if fresh && c.command_type == archive::CONSUME {
            Some(handoff(&a, &receipt)?)
        } else {
            None
        };
        Ok(json!({"receipt":receipt,"fresh_handoff":fresh_handoff}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const TOKEN: &[u8] = b"\x0a\x03tok\x12\x02ac\x1a\x04name";
    fn original(bytes: &[u8]) -> Value {
        serde_json::to_value(RawObject::new(bytes)).unwrap()
    }
    fn select() -> Handoff {
        Handoff {
            schema: "olmo-image-archive-handoff/1".into(),
            consumption_command_id: archive::CONSUME_ID.into(),
            consumption_sequence: 1380,
            consumption_head: "f".repeat(64),
            original_observation_id: status::ORIGINAL.into(),
            last_read_observation_id: status::LAST.into(),
            prior_status_observation_id: status::OBSERVATION.into(),
            image_id: status::IMAGE.into(),
            last_entry_id: "1234567890100-0".into(),
            collector_sha256: archive::collector_sha256(),
        }
    }
    fn page(before: &str, after: &str, frames: Vec<Value>, closed: bool) -> Value {
        json!({"method":"ImageJoinStreaming","request":original(&join_with_timeout(status::IMAGE,before,true,50.0)),
            "responses":frames,"rpc_entered":true,"stream_complete":closed,"explicit_eof":false,
            "input_cursor":before,"last_cursor":after})
    }
    fn capture(h: &Handoff) -> Value {
        let next = "1234567890101-0";
        let mut log = vec![0x1a, 15];
        log.extend(next.bytes());
        json!({"schema":"olmo-image-archive-capture/1","handoff":h,"sdk_version":"1.4.2","proto_sha256":PROTO,
            "token_info":{"method":"TokenInfoGet","request":original(&[]),"response":original(TOKEN),"rpc_entered":true},
            "pages":[page(&h.last_entry_id,next,vec![original(&log)],true),page(next,next,vec![original(b"\x0a\x02\x08\x01\x2a\x09\x2a\x072025.06")],false)],
            "elapsed_ms":2600,"stop_reason":"terminal"})
    }
    fn read(v: &Value, h: &Handoff) -> Result<(core::Outcome, usize), LabError> {
        classify(&serde_json::to_vec(v).unwrap(), h, TOKEN)
    }
    #[test]
    fn terminal_across_contiguous_pages_reopens_exact_archive() {
        let h = select();
        let v = capture(&h);
        let raw = serde_json::to_vec(&v).unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let arcs = ArchiveStore::create(&tmp.path().join("archive")).unwrap();
        let stored = store_original(&raw, &arcs).unwrap();
        assert!(stored == original_ref(&raw).unwrap());
        assert_eq!(
            classify(&reopen(&arcs, &stored, &hash(&raw)).unwrap(), &h, TOKEN).unwrap(),
            (core::Outcome::Completed, 2)
        );
        let mut failed = v.clone();
        failed["pages"][1]["responses"][0] = original(b"\x0a\x02\x08\x02");
        assert_eq!(read(&failed, &h).unwrap(), (core::Outcome::Failed, 2));
        let mut pending = v;
        pending["pages"][1]["responses"] = json!([]);
        pending["stop_reason"] = json!("no_progress");
        pending["pages"][1]["stream_complete"] = json!(true);
        assert_eq!(read(&pending, &h).unwrap(), (core::Outcome::Uncertain, 1));
    }
    #[test]
    fn rejects_unbound_cursor_identity_and_incomplete_success() {
        let h = select();
        let v = capture(&h);
        let mut malformed = Vec::new();
        let mut q = v.clone();
        q["pages"][0]["last_cursor"] = json!("1234567890103-0");
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][0]["stream_complete"] = json!(false);
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][1]["request"] = original(&join_with_timeout(status::IMAGE, "", true, 50.0));
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][1]["request"] = original(&join_with_timeout(
            status::IMAGE,
            "1234567890101-0",
            false,
            50.0,
        ));
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][1]["responses"][0] = original(b"\x20\x01");
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][1]["responses"][0] = original(b"\x0a\x02\x08\x01");
        malformed.push(q);
        let mut q = v.clone();
        q["token_info"]["response"] = original(b"\x0a\x03tok\x12\x02XX\x1a\x04name");
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][1]["responses"]
            .as_array_mut()
            .unwrap()
            .push(original(&[]));
        malformed.push(q);
        let mut q = v.clone();
        q["elapsed_ms"] = json!(DEADLINE_MS + 1);
        malformed.push(q);
        let mut q = v.clone();
        q["handoff"]["consumption_head"] = json!("a".repeat(64));
        malformed.push(q);
        let mut q = v.clone();
        q["pages"][0]["responses"][0]["sha256"] = json!("a".repeat(64));
        malformed.push(q);
        let mut q = v.clone();
        q["pages"] = json!([
            v["pages"][0],
            v["pages"][0],
            v["pages"][0],
            v["pages"][0],
            v["pages"][1]
        ]);
        malformed.push(q);
        for q in malformed {
            assert!(read(&q, &h).is_err());
        }
        let mut pending = v;
        pending["stop_reason"] = json!("deadline");
        pending["elapsed_ms"] = json!(DEADLINE_MS + 3);
        assert_eq!(read(&pending, &h).unwrap().0, core::Outcome::Uncertain);
        let mut used = STREAM - 5;
        assert!(bounded_object(&RawObject::new(b"a"), &mut used).is_err());
    }
}
