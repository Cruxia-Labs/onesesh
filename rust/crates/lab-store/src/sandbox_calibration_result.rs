//! Recover the selected calibration result from authenticated Modal stdout originals.
//! The owning collector supplies the sandbox/task and checks its own terminal wait.
use super::{invalid, stdout};
use base64::{
    alphabet,
    engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use lab_core::{validate_digest, validate_id, worker_gate::SandboxIdentityV1, LabError};

pub(super) const MAX_RESULT: usize = 8 * 1024 * 1024;
const MAX_LINE: usize = 4096;
const CHUNK_BYTES: usize = 2400;

/// Mirrors Python b64decode(validate=True), including ignored unused final bits. The final SHA-256 binds the decoded bytes.
fn chunk(data: &[u8]) -> Result<Vec<u8>, LabError> {
    const ENGINE: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new().with_decode_allow_trailing_bits(true),
    );
    let bytes = ENGINE
        .decode(data)
        .map_err(|_| invalid("Malformed calibration chunk encoding"))?;
    if bytes.is_empty() || bytes.len() > CHUNK_BYTES {
        return Err(invalid("Calibration chunk exceeds its bounds"));
    }
    Ok(bytes)
}

fn decode_lines(stdout: &[u8], selection: &str) -> Result<Vec<u8>, LabError> {
    let prefix = format!("catechism-result-v1 {selection} ");
    let mut output = Vec::new();
    let mut lines = stdout.split_inclusive(|&ch| ch == b'\n');
    while let Some(line) = lines.next() {
        let line = line
            .strip_suffix(b"\n")
            .ok_or_else(|| invalid("Unterminated calibration line"))?;
        if line.len() > MAX_LINE {
            return Err(invalid("Calibration line exceeds its bound"));
        }
        let payload = line
            .strip_prefix(prefix.as_bytes())
            .ok_or_else(|| invalid("Calibration selection differs"))?;
        if payload.starts_with(b"end ") {
            let expected = format!("end {} {}", output.len(), sagrada_lab::sha256(&output));
            if output.is_empty() || payload != expected.as_bytes() || lines.next().is_some() {
                return Err(invalid("Calibration end marker, length or digest differs"));
            }
            return Ok(output);
        }
        let sep = payload
            .iter()
            .position(|&c| c == b' ')
            .ok_or_else(|| invalid("Missing calibration chunk"))?;
        if &payload[..sep] != output.len().to_string().as_bytes() {
            return Err(invalid("Calibration offset differs"));
        }
        let part = chunk(&payload[sep + 1..])?;
        if part.len() > MAX_RESULT - output.len() {
            return Err(invalid("Calibration result exceeds its bound"));
        }
        output.extend_from_slice(&part);
    }
    Err(invalid("Incomplete calibration result"))
}

/// This function verifies transport framing. Its return confers neither provenance nor dispatch authority.
pub(crate) fn decode(
    identity: &SandboxIdentityV1,
    selection_sha256: &str,
    request: &[u8],
    frames: &[Vec<u8>],
) -> Result<Vec<u8>, LabError> {
    validate_digest(selection_sha256)?;
    for (id, prefix) in [(&identity.sandbox_id, "sb-"), (&identity.task_id, "ta-")] {
        validate_id(id)?;
        if !id.starts_with(prefix) || id.len() == prefix.len() {
            return Err(invalid("Invalid calibration provider owner"));
        }
    }
    let stream =
        stdout::calibration_stream(&identity.sandbox_id, &identity.task_id, request, frames)?;
    decode_lines(&stream, selection_sha256)
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::engine::general_purpose::STANDARD;
    use serde::Deserialize;

    #[derive(Deserialize)]
    struct Fixture {
        sandbox: String,
        task: String,
        selection: String,
        request: String,
        frames: Vec<String>,
        result_bytes: usize,
        result_sha256: String,
    }

    fn fixture() -> (Fixture, SandboxIdentityV1, Vec<u8>, Vec<Vec<u8>>) {
        let item: Fixture = serde_json::from_str(include_str!(
            "../tests/fixtures/catechism/calibration-stdout-modal-1.4.2.json"
        ))
        .unwrap();
        let identity = SandboxIdentityV1 {
            sandbox_id: item.sandbox.clone(),
            task_id: item.task.clone(),
        };
        let req = STANDARD.decode(&item.request).unwrap();
        let frames = item
            .frames
            .iter()
            .map(|s| STANDARD.decode(s).unwrap())
            .collect();
        (item, identity, req, frames)
    }

    #[test]
    fn decodes_python_encoder_and_pinned_sdk_across_arbitrary_log_boundaries() {
        let (item, id, req, frames) = fixture();
        let original = decode(&id, &item.selection, &req, &frames).unwrap();
        assert_eq!(
            original,
            (0..item.result_bytes)
                .map(|i| (i % 251) as u8)
                .collect::<Vec<_>>()
        );
        assert_eq!(sagrada_lab::sha256(&original), item.result_sha256);
    }

    #[test]
    fn rejects_foreign_task_sandbox_selection_and_truncated_frame_sequence() {
        let (item, mut id, req, frames) = fixture();
        assert!(decode(&id, &"0".repeat(64), &req, &frames).is_err());
        assert!(decode(&id, &item.selection, &req, &frames[..frames.len() - 1]).is_err());
        id.task_id = "ta-another".into();
        assert!(decode(&id, &item.selection, &req, &frames).is_err());
        id.task_id = item.task;
        id.sandbox_id = "sb-another".into();
        assert!(decode(&id, &item.selection, &req, &frames).is_err());
    }

    #[test]
    fn rejects_duplicate_offsets_bad_finals_excess_padding_and_results_after_end() {
        let sel = "a".repeat(64);
        let prefix = format!("catechism-result-v1 {sel} ");
        let body = format!("{prefix}0 YQ==\n");
        let end = format!("{prefix}end 1 {}\n", sagrada_lab::sha256(b"a"));
        let complete = format!("{body}{end}");
        assert_eq!(decode_lines(complete.as_bytes(), &sel).unwrap(), b"a");
        // Python's strict decoder ignores unused low bits before the padding.
        assert_eq!(
            decode_lines(complete.replace("YQ==", "YR==").as_bytes(), &sel).unwrap(),
            b"a"
        );
        for wrong in [
            format!("{body}{body}{end}"),
            format!("{body}{end}{body}"),
            complete.trim_end().to_string(),
            complete.replace("end 1", "end 01"),
            complete.replace(&sagrada_lab::sha256(b"a"), &"0".repeat(64)),
            complete.replace("YQ==", "YQ==="),
            complete.replace("YQ==", "YWJj="),
            complete.replace("YQ==", &"A".repeat(MAX_LINE + 1)),
            complete.replace("YQ==", &STANDARD.encode(vec![4; CHUNK_BYTES + 1])),
        ] {
            assert!(decode_lines(wrong.as_bytes(), &sel).is_err());
        }
    }

    #[test]
    fn calibration_frame_allowance_preserves_the_older_readers_smaller_limits() {
        let (item, id, req, frames) = fixture();
        // task_id only: metadata, no result bytes or terminal marker.
        let metadata = [0x0a, 0x00].to_vec();
        let mut extended = vec![metadata.clone(); 257];
        extended.extend_from_slice(&frames);
        assert!(decode(&id, &item.selection, &req, &extended).is_ok());
        assert!(
            stdout::cpu_witness_stream(&id.sandbox_id, &id.task_id, &req, &extended, 8192).is_err()
        );
        let mut too_many = vec![metadata; 8192];
        too_many.extend_from_slice(&frames);
        assert!(decode(&id, &item.selection, &req, &too_many).is_err());
        let oversized = vec![vec![0; MAX_RESULT * 2 + 1]];
        assert!(decode(&id, &item.selection, &req, &oversized).is_err());
    }
}
