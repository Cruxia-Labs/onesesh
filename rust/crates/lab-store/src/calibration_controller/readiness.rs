use super::{check, Controller};
use crate::modal_sidecar::{monotonic_ns, IoOutcome};
use lab_core::{canonical_record_bytes, LabError};
use serde_json::json;

impl Controller {
    /// The selected sender must recognize this kernel peer before we commit
    /// the only start. This exchange has no journal write or provider action.
    pub(super) fn verify_sender_session(&self) -> Result<(), LabError> {
        let deadline = monotonic_ns()?
            .checked_add(30_000_000_000)
            .ok_or_else(|| LabError::Conflict("calibration peer deadline overflow".into()))?;
        let body = canonical_record_bytes(&json!({
            "schema":"catechism-calibration-peer-ready/1",
            "ticket_sha256":self.enrollment.ticket_sha256,
            "config_sha256":self.peer.configuration_sha256(),
            "pid":std::process::id(),
            "deadline_ns":deadline,
        }))?;
        let socket = self.peer.connect(deadline)?;
        let mut frame = (body.len() as u32).to_be_bytes().to_vec();
        frame.extend_from_slice(&body);
        check(socket.write(&frame, deadline) == frame.len())?;
        let (reply, fds, result) = socket.read_frame_fd(2048, deadline, true);
        let expected = canonical_record_bytes(&json!({
            "schema":"catechism-calibration-peer-ready-result/1",
            "request_sha256":sagrada_lab::sha256(&body),
        }))?;
        check(result == IoOutcome::ResponseComplete && fds.is_empty()
            && reply.get(4..) == Some(expected.as_slice()) && monotonic_ns()? < deadline)?;
        self.peer.check()
    }
}
