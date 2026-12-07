use super::*;
use super::stdout::{field, Field};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Pages {
    pages: Vec<Stream>,
}

fn bad() -> LabError {
    invalid("Invalid paged inspector log")
}

fn cursor(raw: &[u8]) -> Result<(u64, u64), LabError> {
    let s = std::str::from_utf8(raw).map_err(|_| bad())?;
    let (ms, seq) = s.split_once('-').ok_or_else(bad)?;
    let component = |part: &str| {
        if part.is_empty() || (part.len() > 1 && part.starts_with('0')) ||
            !part.bytes().all(|byte| byte.is_ascii_digit()) { return Err(bad()); }
        part.parse::<u64>().map_err(|_| bad())
    };
    Ok((component(ms)?, component(seq)?))
}

fn item(mut raw: &[u8], fd: u8, out: &mut Vec<u8>, maximum: usize) -> Result<(), LabError> {
    let (mut data, mut descriptor) = (None, None);
    while !raw.is_empty() {
        match field(&mut raw)? {
            (1, Field::Bytes(value)) if data.is_none() => data = Some(value),
            (8, Field::Int(value)) if descriptor.is_none() => descriptor = Some(value),
            (1 | 8, _) => return Err(bad()),
            _ => {}
        }
    }
    let data = data.unwrap_or_default();
    if descriptor.is_some_and(|v| v != 0 && v != u64::from(fd)) ||
        data.len() > maximum - out.len() || std::str::from_utf8(data).is_err() {return Err(bad());}
    out.extend_from_slice(data);
    Ok(())
}

pub(super) fn output(stream: &Pages, sandbox: &str, task: &str, fd: u8, maximum: usize)
    -> Result<Vec<u8>, LabError> {
    if !matches!(fd, 1 | 2) || !(1..=2).contains(&stream.pages.len()) {return Err(bad());}
    let mut base = Vec::new();
    super::super::proto_bytes(&mut base, 1, sandbox.as_bytes());
    base.extend_from_slice(&[0x10, fd, 0x1d]);
    base.extend_from_slice(&5f32.to_le_bytes());
    let mut out = Vec::new();
    let mut remaining = maximum + 65536;
    let mut frames_left = 256usize;
    let mut last = (0,0);
    let mut last_text = Vec::new();
    let mut bare_payload = false;
    let mut eof = false;
    for (index, page) in stream.pages.iter().enumerate() {
        let mut expected = base.clone();
        if index > 0 {
            if eof || last_text.is_empty() || bare_payload { return Err(bad()); }
            super::super::proto_bytes(&mut expected, 4, &last_text);
        }
        if page.request.bytes(1024)? != expected ||
            page.frames.len() > frames_left {return Err(bad());}
        frames_left -= page.frames.len();
        for frame in &page.frames {
            if eof {return Err(bad());}
            let frame = frame.bytes(remaining)?;
            remaining -= frame.len();
            let start = out.len();
            let (mut id, mut entry, mut end) = (None, None, None);
            let mut raw = frame.as_slice();
            while !raw.is_empty() {
                match field(&mut raw)? {
                    (1, Field::Bytes(v)) if id.is_none() => id = Some(v),
                    (2, Field::Bytes(v)) => item(v, fd, &mut out, maximum)?,
                    (5, Field::Bytes(v)) if entry.is_none() => entry = Some(v),
                    (14, Field::Int(v @ 0..=1)) if end.is_none() => end = Some(v),
                    (1 | 2 | 5 | 14, _) => return Err(bad()),
                    _ => {}
                }
            }
            let data = start < out.len();
            if id.is_some_and(|v| !v.is_empty() && v != task.as_bytes()) ||
                (data && id != Some(task.as_bytes())) {return Err(bad());}
            if let Some(raw) = entry.filter(|v| !v.is_empty()) {
                let current = cursor(raw)?;
                if current <= last {return Err(bad());}
                last = current;
                last_text = raw.to_vec();
            } else if data {
                bare_payload = true;
            }
            eof = end == Some(1);
        }
    }
    if !eof || out.is_empty() {return Err(invalid("Paged inspector stream has no complete output"));}
    Ok(out)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FailureDetail {
    reason: String,
    pages: usize,
    frames: usize,
    empty_frames: usize,
    output_bytes: usize,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Incomplete {
    schema: String,
    query_sha256: String,
    complete: bool,
    account: IncompleteRpc,
    task: IncompleteRpc,
    wait: IncompleteRpc,
    #[serde(deserialize_with="Option::<Pages>::deserialize")]
    stderr: Option<Pages>,
    #[serde(deserialize_with="Option::<Pages>::deserialize")]
    stdout: Option<Pages>,
    failure_phase: String,
    failure_detail: FailureDetail,
}

pub(super) fn unpack(raw: &[u8], q: &[u8]) -> Result<Reply<Pages>, LabError> {
    let (header, body) = raw.split_at_checked(4).ok_or_else(bad)?;
    if body.is_empty() || body.len()>super::super::MAX_FRAME ||
       body.len()!=u32::from_be_bytes(header.try_into().unwrap()) as usize {return Err(bad());}
    let status: Completion = serde_json::from_slice(body).map_err(|_|bad())?;
    if status.complete {return serde_json::from_slice(body).map_err(|_|bad());}
    let p: Incomplete = serde_json::from_slice(body).map_err(|_|bad())?;
    let d = p.failure_detail;
    let stream = match p.failure_phase.as_str() {
        "stderr" => p.stderr.as_ref(),
        "stdout" => p.stdout.as_ref(),
        "open_client"|"account"|"task"|"wait"|"sender_check"|"close_client"|"deadline" => None,
        _ => return Err(bad())
    };
    if p.complete || p.schema != "olmo-native-readback-paged/2" || p.query_sha256 != sagrada_lab::sha256(q)
      || !p.account.matches("TokenInfoGet") || !p.task.matches("SandboxGetTaskId") || !p.wait.matches("SandboxWait")
      || d.pages > 2 || d.frames > 256 || d.empty_frames > d.frames || d.output_bytes > 1048576
      || stream.map_or(d.pages != 0 || d.frames!=0 || d.output_bytes!=0, |v| {
         d.pages!=v.pages.len() || d.frames!=v.pages.iter().map(|v|v.frames.len()).sum::<usize>()
      }) || !matches!(d.reason.as_str(),"invalid_cursor"|"cursor_not_advanced"|"deadline"|"cancelled"|"selection"|
        "stream_terminated"|"rpc_internal"|"rpc_service"|"connection"|"rpc_failure"|"wrong_type"|"frame_limit"|
        "wire_limit"|"wrong_task"|"wrong_descriptor"|"output_limit"|"wire_size"|"empty_output"|"page_limit"|
        "no_resume_cursor"|"unsuccessful_wait"|"cleanup") {return Err(bad());}
    Err(invalid(&format!("Paged inspector observation incomplete during {} ({})", p.failure_phase, d.reason)))
}
