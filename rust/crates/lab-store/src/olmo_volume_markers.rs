//! Store admission for two marker writes covered by a separate operator enrollment.
use super::*;
use lab_core::olmo_setup::volume_markers as marker;

impl Store {
    /// The enrolled release is supplied by the trusted caller, independently of the request body.
    /// Collection needs only the original retained consume and survives expiry or pause.
    pub fn supervised_olmo_corrected_setup(
        &mut self,
        c: &Envelope,
        enrolled: Option<&marker::Release>,
    ) -> Result<Response, LabError> {
        let boundary = self
            .receipt("olmo-mount-layout-recovered-observation-01")?
            .ok_or_else(|| storage("corrected setup requires diagnostic receipt at event 1408"))?;
        if boundary.sequence != 1408
            || boundary.head != "d357b0cfcd80e5c9f78e175afd81edb708161c0e9bc513a31e4bceadae399261"
            || boundary.request_hash
                != "8d2ed058eea3a8e4beb13065fd5423e464a506c1ee562facdcc450661dbc0411"
        {
            return Err(LabError::Conflict(
                "different diagnostic receipt at corrected setup origin".into(),
            ));
        }
        self.commit_corrected_setup(c, enrolled)
    }

    fn commit_corrected_setup(
        &mut self,
        c: &Envelope,
        enrolled: Option<&marker::Release>,
    ) -> Result<Response, LabError> {
        if !marker::is_command(&c.command_type) {
            return Err(LabError::Invalid(
                "expected OLMo volume marker command".into(),
            ));
        }
        validate_envelope(c)?;
        if let Some(receipt) = self.receipt(&c.command_id)? {
            if receipt.request_hash != request_hash(c)? {
                return Err(LabError::Conflict("changed marker request".into()));
            }
            return Ok(Response {
                receipt,
                fresh_handoff: None,
            });
        }
        if marker::is_consume(&c.command_type) {
            let q: marker::Consume = serde_json::from_value(c.payload.clone()).map_err(storage)?;
            if enrolled != Some(&q.release) || self.info()?.generation != q.release.generation {
                return Err(LabError::Conflict(
                    "no matching independent marker release".into(),
                ));
            }
        } else {
            let id = c.payload["consumption_command_id"]
                .as_str()
                .ok_or_else(|| storage("missing corrected attempt"))?;
            let role = &c.payload["role"];

            let receipt = self
                .receipt(id)?
                .ok_or_else(|| storage("marker consume missing"))?;
            if c.payload["consumption_request_sha256"] != receipt.request_hash
                || receipt.outcome["role"] != *role
                || (c.command_type == marker::CPU_OBSERVE
                    && c.payload["original"]["consumption_head"] != receipt.head)
            {
                return Err(LabError::Conflict("different marker consumption".into()));
            }
        }
        self.commit_olmo_setup(c)
    }
}

pub(super) fn handoff(q: &marker::Consume, receipt: &Receipt) -> Value {
    if let Ok(profile) = q.release.cpu_request(&q.role) {
        return json!({"schema":"olmo-verified-workspace-handoff/1","role":q.role,"generation":q.release.generation,
           "consumption_command_id":receipt.command_id,"consumption_sequence":receipt.sequence,"consumption_head":receipt.head,
           "request_sha256":q.request_sha256,"guest_sha256":profile.guest_sha256,"input_sha256":q.release.cpu.input_sha256,
           "reservation_nano_usd":core::CPU_EACH,"maximum_provider_starts":1,"valid_until_unix_seconds":q.release.valid_until_unix_seconds});
    }

    json!({"schema":"olmo-volume-marker-handoff/1","role":q.role,"selection_sha256":q.release.selection_sha256,
        "request_sha256":q.request_sha256,"volume_id":q.release.selection.markers[&q.role].volume_id,
        "consumption_command_id":receipt.command_id,"consumption_sequence":receipt.sequence,"consumption_head":receipt.head,
        "maximum_file_creations":1,"valid_until_unix_seconds":q.release.valid_until_unix_seconds})
}

#[cfg(test)]
#[path = "olmo_volume_marker_tests.rs"]
mod tests;
