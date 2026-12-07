//! Read the pinned Modal protobuf fields used by the bounded native collector.
//! The caller verifies installed transport provenance separately.

use super::{invalid, proto_bytes};
use lab_core::{worker_gate::SandboxIdentityV1, LabError};

fn malformed() -> LabError {
    invalid("Malformed sandbox result protobuf")
}

fn take<'a>(input: &mut &'a [u8], size: usize) -> Result<&'a [u8], LabError> {
    let (field, rest) = input.split_at_checked(size).ok_or_else(malformed)?;
    *input = rest;
    Ok(field)
}

fn varint(input: &mut &[u8]) -> Result<u64, LabError> {
    let mut result = 0;
    for shift in (0..=63).step_by(7) {
        let byte = take(input, 1)?[0];
        if shift == 63 && byte > 1 {
            return Err(malformed());
        }
        result |= u64::from(byte & 0x7f) << shift;
        if byte < 0x80 {
            return Ok(result);
        }
    }
    Err(malformed())
}

pub(crate) enum Field<'a> {
    Int(u64),
    Bytes(&'a [u8]),
    Fixed,
}

pub(crate) fn field<'a>(input: &mut &'a [u8]) -> Result<(u64, Field<'a>), LabError> {
    let tag = varint(input)?;
    let number = tag >> 3;
    if !(1..(1 << 29)).contains(&number) {
        return Err(malformed());
    }
    let value = match tag & 7 {
        0 => Field::Int(varint(input)?),
        1 => {
            take(input, 8)?;
            Field::Fixed
        }
        2 => {
            let size = usize::try_from(varint(input)?).map_err(|_| malformed())?;
            Field::Bytes(take(input, size)?)
        }
        5 => {
            take(input, 4)?;
            Field::Fixed
        }
        _ => return Err(malformed()),
    };
    Ok((number, value))
}

pub(super) fn create_identity(mut create: &[u8]) -> Result<&str, LabError> {
    if create.is_empty() || create.len() > 8192 {
        return Err(malformed());
    }
    let (1, Field::Bytes(sandbox_id)) = field(&mut create)? else {
        return Err(malformed());
    };
    let id = std::str::from_utf8(sandbox_id).map_err(|_| malformed())?;
    if !create.is_empty()
        || id.len() <= 3
        || id.len() > 120
        || !id.starts_with("sb-")
        || !id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(malformed());
    }
    Ok(id)
}

pub(super) fn verify_bootstrap_target(
    identity: &SandboxIdentityV1,
    create: &[u8],
    mut task: &[u8],
) -> Result<(), LabError> {
    if task.len() > 8192 || create_identity(create)? != identity.sandbox_id {
        return Err(invalid("Native create original names a different sandbox"));
    }
    let (mut task_id, mut status) = (None, None);
    let mut seen_result = false;
    while !task.is_empty() {
        match field(&mut task)? {
            (1, Field::Bytes(id)) if task_id.is_none() => task_id = Some(id),
            (2, Field::Bytes(mut result)) if !seen_result => {
                seen_result = true;
                while !result.is_empty() {
                    match field(&mut result)? {
                        (1, Field::Int(value)) if status.is_none() => status = Some(value),
                        (1, _) => return Err(malformed()),
                        _ => {}
                    }
                }
            }
            _ => return Err(malformed()),
        }
    }
    if task_id != Some(identity.task_id.as_bytes()) || status.unwrap_or_default() != 0 {
        return Err(invalid(
            "Native task original differs or is already terminal",
        ));
    }
    Ok(())
}

fn identity_text(value: Option<&[u8]>) -> Result<&str, LabError> {
    let value = value
        .filter(|value| !value.is_empty())
        .ok_or_else(malformed)?;
    std::str::from_utf8(value).map_err(|_| malformed())
}

pub(super) fn token_identity(mut response: &[u8]) -> Result<(&str, &str, &str), LabError> {
    if response.is_empty() || response.len() > 256 * 1024 {
        return Err(malformed());
    }
    let mut seen = [false; 8];
    let (mut token, mut workspace, mut name, mut owner) = (None, None, None, None);
    while !response.is_empty() {
        let (n @ 1..=8, Field::Bytes(mut bytes)) = field(&mut response)? else {
            return Err(malformed());
        };
        if std::mem::replace(&mut seen[n as usize - 1], true) {
            return Err(malformed());
        }
        match n {
            1 => token = Some(bytes),
            2 => workspace = Some(bytes),
            3 => name = Some(bytes),
            4 | 5 if owner.is_none() => {
                let mut id = None;
                while !bytes.is_empty() {
                    match field(&mut bytes)? {
                        (1, Field::Bytes(v)) if id.is_none() => id = Some(v),
                        (1, _) => return Err(malformed()),
                        _ => {}
                    }
                }
                owner = Some(id.ok_or_else(malformed)?);
            }
            4 | 5 => return Err(malformed()),
            _ => {}
        }
    }
    let owner = identity_text(owner)?;
    if owner.len() > 120
        || !owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    {
        return Err(malformed());
    }
    Ok((
        identity_text(token)?,
        identity_text(workspace)?,
        identity_text(name)?,
    ))
}

pub(super) fn successful_wait(mut bytes: &[u8]) -> Result<(), LabError> {
    if bytes.is_empty() || bytes.len() > 8192 {
        return Err(malformed());
    }
    let (1, Field::Bytes(result)) = field(&mut bytes)? else {
        return Err(malformed());
    };
    if !bytes.is_empty() {
        return Err(malformed());
    }
    successful_result(result)
}

fn successful_result(mut result: &[u8]) -> Result<(), LabError> {
    let (mut status, mut exit) = (None, None);
    while !result.is_empty() {
        match field(&mut result)? {
            (1, Field::Int(n)) if status.is_none() => status = Some(n),
            (3, Field::Int(n)) if exit.is_none() => exit = Some(n),
            (1 | 3, _) => return Err(malformed()),
            _ => {}
        }
    }
    if status != Some(1) || exit.unwrap_or_default() != 0 {
        return Err(invalid("Sandbox did not exit successfully"));
    }
    Ok(())
}

/// Some OLMo sandbox waits carry both a GenericResult and a second record
/// containing the same result and its app ID. The recording keeps the original
/// wire bytes, including the second record, for subsequent verification.
pub(super) fn successful_olmo_wait(mut bytes: &[u8], create_app: Option<&str>) -> Result<(), LabError> {
    if bytes.is_empty() || bytes.len() > 8192 {
        return Err(malformed());
    }
    let (mut result, mut details) = (None, None);
    while !bytes.is_empty() {
        match field(&mut bytes)? {
            (1, Field::Bytes(v)) if result.is_none() => result = Some(v),
            (2, Field::Bytes(v)) if details.is_none() => details = Some(v),
            _ => return Err(malformed()),
        }
    }
    let result = result.ok_or_else(malformed)?;
    successful_result(result)?;
    if let Some(mut record) = details {
        let (mut repeated_result, mut app) = (None, None);
        while !record.is_empty() {
            match field(&mut record)? {
                (1, Field::Bytes(v)) if repeated_result.is_none() => repeated_result = Some(v),
                (2, Field::Bytes(v)) if app.is_none() => app = Some(v),
                _ => return Err(malformed()),
            }
        }
        let expected = create_app.ok_or_else(|| invalid("OLMo wait lacks its original create app"))?;
        if repeated_result != Some(result) || app != Some(expected.as_bytes()) {
            return Err(invalid("OLMo wait result or app differs from its original"));
        }
    }
    Ok(())
}

fn append_item(mut item: &[u8], result: &mut Vec<u8>) -> Result<(), LabError> {
    let (mut data, mut descriptor) = (None, None);
    while !item.is_empty() {
        match field(&mut item)? {
            (1, Field::Bytes(raw)) if data.is_none() => data = Some(raw),
            (8, Field::Int(n @ 0..=1)) if descriptor.is_none() => descriptor = Some(n),
            (1 | 8, _) => return Err(malformed()),
            _ => {}
        }
    }
    let data = data.unwrap_or_default();
    if result.len() + data.len() > 8192 || std::str::from_utf8(data).is_err() {
        return Err(malformed());
    }
    result.extend_from_slice(data);
    Ok(())
}

pub(super) fn read(
    identity: &SandboxIdentityV1,
    request: &[u8],
    frames: &[Vec<u8>],
) -> Result<Vec<u8>, LabError> {
    let mut expected = Vec::new();
    proto_bytes(&mut expected, 1, identity.sandbox_id.as_bytes());
    expected.extend_from_slice(&[0x10, 1, 0x1d]);
    expected.extend_from_slice(&5_f32.to_le_bytes());
    if request != expected || frames.is_empty() || frames.len() > 64 {
        return Err(malformed());
    }
    let mut result = Vec::new();
    let (mut remaining, mut eof) = (32 * 1024, false);
    for frame in frames {
        if frame.is_empty() || eof || frame.len() > remaining {
            return Err(malformed());
        }
        remaining -= frame.len();
        let mut bytes = frame.as_slice();
        let (mut task, mut frame_eof) = (None, None);
        while !bytes.is_empty() {
            match field(&mut bytes)? {
                (1, Field::Bytes(raw)) if task.is_none() => {
                    if !raw.is_empty() && raw != identity.task_id.as_bytes() {
                        return Err(invalid("Sandbox stdout task differs"));
                    }
                    task = Some(raw);
                }
                (2, Field::Bytes(raw)) => append_item(raw, &mut result)?,
                (14, Field::Int(n @ 0..=1)) if frame_eof.is_none() => frame_eof = Some(n),
                (1 | 2 | 14, _) => return Err(malformed()),
                _ => {}
            }
        }
        eof = frame_eof == Some(1);
    }
    if !eof || result.is_empty() {
        return Err(invalid("Incomplete sandbox stdout"));
    }
    Ok(result)
}

pub(crate) fn terminal_task(mut bytes:&[u8])->Result<String,LabError> {
    let (mut name, mut summary)=(None,None);
    while !bytes.is_empty() {
        match field(&mut bytes)? {
            (1,Field::Bytes(id)) if name.is_none()=>name=Some(identity_text(Some(id))?),
            (2,Field::Bytes(raw)) if summary.is_none()=>summary=Some(raw),
            _=>return Err(malformed()),
        }
    }
    if let Some(mut raw)=summary {
        let mut status=None;
        while !raw.is_empty() {
            match field(&mut raw)? {
                (1,Field::Int(n)) if status.is_none()=>status=Some(n),
                (1,_)=>return Err(malformed()), _=>{}
            }
        }
        if !matches!(status,None|Some(0|1)) {return Err(invalid("OLMo task lookup reported failure"));}
    }
    let name=name.ok_or_else(malformed)?;
    if !name.starts_with("ta-") || name.len()<=3 || name.len()>120 ||
        !name.bytes().all(|b| b.is_ascii_alphanumeric()||matches!(b,b'-'|b'_')) {return Err(malformed());}
    Ok(name.to_owned())
}

/// Read one descriptor from its exact bounded stream. Every frame carrying
/// bytes must name the selected task. Metadata and an empty EOF may omit it.
pub(super) fn olmo_stream(sandbox:&str,task:&str,fd:u8,request:&[u8],frames:&[Vec<u8>],maximum:usize)->Result<Vec<u8>,LabError> {
    scoped_stream(sandbox,task,fd,request,frames,StreamBounds::historical(maximum),true).map(|(out,_)|out)
}

/// The CPU witness also binds fresh challenge bytes, a task lookup and a successful wait
/// to its exact sandbox. A missing task annotation is recorded in its public projection.
pub(crate) fn cpu_witness_stream(sandbox:&str,task:&str,request:&[u8],frames:&[Vec<u8>],maximum:usize)->Result<(Vec<u8>,bool),LabError> {
    scoped_stream(sandbox,task,1,request,frames,StreamBounds::historical(maximum),false)
}
struct StreamBounds {
    data_bytes: usize,
    wire_bytes: usize,
    frames: usize,
}

impl StreamBounds {
    fn historical(maximum: usize) -> Self {
        Self { data_bytes: maximum, wire_bytes: maximum.saturating_add(65536), frames: 256 }
    }
}

pub(super) fn calibration_stream(
    sandbox: &str, task: &str, request: &[u8], frames: &[Vec<u8>],
) -> Result<Vec<u8>, LabError> {
    // The public Python reader caps all protobufs together at twice the result bound.
    let bytes = 2 * super::calibration_result::MAX_RESULT;
    let bounds = StreamBounds { data_bytes: bytes, wire_bytes: bytes, frames: 8192 };
    scoped_stream(sandbox, task, 1, request, frames, bounds, false).map(|(out, _)| out)
}

fn scoped_stream(sandbox:&str,task:&str,fd:u8,request:&[u8],frames:&[Vec<u8>],bounds:StreamBounds,require_task:bool)->Result<(Vec<u8>,bool),LabError> {
    let mut expected=Vec::new();
    proto_bytes(&mut expected,1,sandbox.as_bytes());
    expected.extend_from_slice(&[0x10,fd,0x1d]);
    expected.extend_from_slice(&5f32.to_le_bytes());
    if !matches!(fd,1|2) || request!=expected || frames.is_empty() || frames.len()>bounds.frames {return Err(malformed());}
    let mut out=Vec::new();
    let mut remaining=bounds.wire_bytes;
    let mut eof=false;
    let mut all_data_frames_named_task=true;
    for frame in frames {
        if eof || frame.is_empty() || frame.len()>remaining {return Err(malformed());}
        remaining-=frame.len();
        let start=out.len();
        let (mut id,mut end)=(None,None);
        let mut bytes=frame.as_slice();
        while !bytes.is_empty() {
            match field(&mut bytes)? {
                (1,Field::Bytes(raw)) if id.is_none()=>id=Some(raw),
                (14,Field::Int(n@0..=1)) if end.is_none()=>end=Some(n),
                (2,Field::Bytes(mut item))=>{
                    let (mut data,mut desc)=(None,None);
                    while !item.is_empty() {
                        match field(&mut item)? {
                            (1,Field::Bytes(raw)) if data.is_none()=>data=Some(raw),
                            (8,Field::Int(n)) if desc.is_none()=>desc=Some(n),
                            (1|8,_)=>return Err(malformed()), _=>{}
                        }
                    }
                    let raw=data.unwrap_or_default();
                    if !matches!(desc,None|Some(0)) && desc!=Some(u64::from(fd)) ||
                        raw.len()>bounds.data_bytes-out.len() || std::str::from_utf8(raw).is_err() {return Err(malformed());}
                    out.extend_from_slice(raw);
                }
                (1|2|14,_)=>return Err(malformed()), _=>{}
            }
        }
        if id.is_some_and(|id|!id.is_empty() && id!=task.as_bytes()) {
            return Err(invalid("OLMo log task differs"));
        }
        if out.len()!=start && id!=Some(task.as_bytes()) {
            if require_task {return Err(invalid("OLMo log task differs"));}
            all_data_frames_named_task=false;
        }
        eof=end==Some(1);
    }
    if !eof || out.is_empty() {return Err(invalid("OLMo log incomplete"));}
    Ok((out,all_data_frames_named_task))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Serialized with Modal 1.4.2's pinned SandboxWaitResponse,
    // SandboxGetLogsRequest and TaskLogsBatch classes.
    const WAIT: &[u8] = b"\n\x02\x08\x01";
    const REQUEST: &[u8] = b"\n\x0asb-fixture\x10\x01\x1d\x00\x00\xa0\x40";
    const FIRST: &[u8] =
        b"\n\x0ata-fixture\x12\x0f\n\x02{\"9\x00\x00\x00\x00\x00\x00\xf8?@\x01*\x031-0";
    const LAST: &[u8] = b"\n\x0ata-fixture\x12\x0b\n\x05x\":1}@\x01`{p\x01";

    #[test]
    fn olmo_wait_preserves_legacy_and_checks_the_observed_result_details() {
        // Same field sequence, lengths and status/data bytes as the 41-byte
        // original. The 25-byte application identifier is generated.
        let app = "ap-0123456789012345678901";
        let result = b"\x08\x01\x2a\x00";
        let item = |field, value: &[u8]| { let mut v = Vec::new(); proto_bytes(&mut v, field, value); v };
        let primary = item(1, result);
        let repeated = item(1, result);
        let named = item(2, app.as_bytes());
        let details = [repeated.as_slice(), named.as_slice()].concat();
        let secondary = item(2, &details);
        let wait = [primary.as_slice(), secondary.as_slice()].concat();
        assert_eq!(wait.len(), 41);
        assert!(successful_wait(&wait).is_err());
        successful_olmo_wait(WAIT, None).unwrap();
        successful_olmo_wait(&primary, Some(app)).unwrap();
        successful_olmo_wait(&wait, Some(app)).unwrap();
        successful_olmo_wait(&[secondary.as_slice(), primary.as_slice()].concat(), Some(app)).unwrap();
        assert!(successful_olmo_wait(&wait, None).is_err());
        assert!(successful_olmo_wait(&wait, Some("ap-other")).is_err());
        for wrong in [
            [item(1, b"\x08\x02"), named.clone()].concat(),
            [item(1, b"\x08\x01\x18\x01"), named.clone()].concat(),
            [details.clone(), named.clone()].concat(),
            [details.clone(), repeated.clone()].concat(),
            [details.clone(), item(3, b"extra")].concat(),
            repeated.clone(), named.clone(),
        ] {
            assert!(successful_olmo_wait(&[primary.clone(), item(2, &wrong)].concat(), Some(app)).is_err());
        }
        for wrong in [
            [wait.clone(), primary.clone()].concat(), [wait.clone(), secondary.clone()].concat(),
            [wait.clone(), item(9, result)].concat(), secondary.clone(), vec![0x10,1],
            [item(1,b"\x08\x01\x08\x01"), item(2,&[item(1,b"\x08\x01\x08\x01"),named].concat())].concat(),
        ] {
            assert!(successful_olmo_wait(&wrong, Some(app)).is_err());
        }
    }

    #[test]
    fn sandbox_stdout_reassembles_modal_frames_and_checks_original_wait() {
        let identity = SandboxIdentityV1 {
            sandbox_id: "sb-fixture".into(),
            task_id: "ta-fixture".into(),
        };
        successful_wait(WAIT).unwrap();
        assert!(successful_wait(b"\n\x04\x08\x01\x18\x07").is_err());
        assert!(successful_wait(b"\n\x04\x08\x01\x08\x02").is_err());
        let full = [FIRST.to_vec(), LAST.to_vec()];
        assert_eq!(read(&identity, REQUEST, &full).unwrap(), b"{\"x\":1}");
        assert!(read(&identity, b"unbound request", &full).is_err());
        for invalid in [
            FIRST.to_vec(),
            LAST[..LAST.len() - 1].to_vec(),
            b"\n\x08ta-other\x12\x06\n\x02{}@\x01p\x01".to_vec(),
            b"\n\x0ata-fixture\x12\x06\n\x02{}@\x02p\x01".to_vec(),
            vec![0xff; 32 * 1024 + 1],
        ] {
            assert!(read(&identity, REQUEST, &[invalid]).is_err());
        }
        assert!(read(&identity, REQUEST, &[LAST.to_vec(), FIRST.to_vec()]).is_err());
    }
}
