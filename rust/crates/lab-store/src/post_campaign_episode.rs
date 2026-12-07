//! Private supervisor selection for handing one verified export to its originating
//! investigation on the recovered ledger. The ordinary scientific reducer still
//! verifies the artifact and commits the grant under the sole writer lock.
use crate::{
    event_hash, integer, read_entity, read_info, read_receipt, storage, Event, Store, StoreInfo,
    SCHEMA_VERSION,
};
use lab_core::{request_hash, validate_digest, validate_envelope, validate_id, Envelope, LabError};
use rusqlite::Connection;
use serde::{Deserialize, Serialize};
use serde_json::json;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PostCampaignEpisode {
    pub closed: StoreInfo,
    pub close_command_id: String,
    pub export_source_head: String,
    pub export_source_sequence: u64,
    pub session_id: String,
    pub investigation_id: String,
    pub question_sha256: String,
    pub export_sha256: String,
    pub export_bytes: u64,
}

fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "different closed campaign or selected episode".into(),
        ))
    }
}

impl PostCampaignEpisode {
    pub fn grant_id(&self) -> String {
        let raw = serde_json::to_vec(&[
            "catechism-codex/1",
            "olmo-qualification",
            &self.investigation_id,
        ])
        .expect("a string array serializes");
        format!("cx-olmo-qualification-{}", sagrada_lab::sha256(&raw))
    }

    fn validate(&self) -> Result<(), LabError> {
        validate_id(&self.close_command_id)?;
        validate_id(&self.closed.generation)?;
        for pin in [
            &self.closed.head,
            &self.export_source_head,
            &self.question_sha256,
            &self.export_sha256,
        ] {
            validate_digest(pin)?;
        }
        for (id, prefix) in [
            (&self.session_id, "cx-session-"),
            (&self.investigation_id, "cx-investigation-"),
        ] {
            validate_digest(id.strip_prefix(prefix).unwrap_or(""))?;
        }
        require(
            self.closed.schema_version == SCHEMA_VERSION
                && self.closed.sequence > 0
                && self.export_source_sequence > 0
                && self.export_source_sequence < self.closed.sequence
                && self.closed.sequence <= i64::MAX as u64 - 3
                && (1..=4 * 1024 * 1024).contains(&self.export_bytes),
        )
    }

    /// The three identities and their exact payloads match the public Codex client.
    pub fn check_command(&self, c: &Envelope) -> Result<(), LabError> {
        validate_envelope(c)?;
        require(c.expected_head.is_none())?;
        let p = &c.payload;
        match c.command_type.as_str() {
            "session.create" => require(
                c.command_id == self.session_id
                    && c.preconditions.is_empty()
                    && p == &json!({"session_id":self.session_id}),
            ),
            "investigation.create" => {
                let question = p["question"]
                    .as_str()
                    .ok_or_else(|| LabError::Invalid("missing question".into()))?;
                require(
                    c.command_id == self.investigation_id
                        && c.preconditions.is_empty()
                        && sagrada_lab::sha256(question.as_bytes()) == self.question_sha256
                        && p == &json!({"session_id":self.session_id,"investigation_id":self.investigation_id,"question":question}),
                )
            }
            "science.grant" => {
                let id = self.grant_id();
                require(
                    c.command_id == id
                        && c.preconditions.len() == 1
                        && c.preconditions.get(&format!("scientific_grant:{id}")) == Some(&0)
                        && p == &json!({"grant_id":id,"investigation_id":self.investigation_id,"artifact_sha256":self.export_sha256,
                                    "active":true,"provider_disclosure":false}),
                )
            }
            _ => require(false),
        }
    }

    fn verify_close(&self, db: &Connection) -> Result<(), LabError> {
        self.validate()?;
        let (source, source_head): (String, String) = db
            .query_row(
                "SELECT event_json,head FROM events WHERE sequence=?1",
                [integer(self.export_source_sequence)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        let source_event: Event = serde_json::from_str(&source).map_err(storage)?;
        require(
            source_head == self.export_source_head
                && event_hash(source.as_bytes()) == source_head
                && source_event.sequence == self.export_source_sequence
                && source_event.generation == self.closed.generation,
        )?;
        let close = read_receipt(db, &self.close_command_id)?
            .ok_or_else(|| storage("selected campaign close missing"))?;
        let (raw, head): (String, String) = db
            .query_row(
                "SELECT event_json,head FROM events WHERE sequence=?1",
                [integer(self.closed.sequence)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        let event: Event = serde_json::from_str(&raw).map_err(storage)?;
        let close_command_ok =
            match event.command.command_type.as_str() {
                "olmo_path.gpu_close" => event.command.payload["window_sha256"]
                    .as_str()
                    .is_some_and(|window| {
                        validate_digest(window).is_ok()
                            && event.command.command_id == format!("olmo-epoch-{window}-close")
                            && event.command.payload == json!({"window_sha256":window})
                            && event.command.expected_head.is_none()
                            && event.command.preconditions.len() == 1
                            && event.command.preconditions.contains_key("lab:control")
                    }),
                "lab.pause" => event.command.payload == json!({"paused":true}),
                _ => false,
            };
        require(
            close.sequence == self.closed.sequence
                && close.head == self.closed.head
                && head == close.head
                && event_hash(raw.as_bytes()) == head
                && event.generation == self.closed.generation
                && event.command.command_id == self.close_command_id
                && request_hash(&event.command)? == close.request_hash
                && close_command_ok
                && event.writes.iter().any(|w| {
                    w.key == "lab:control" && w.kind == "lab" && w.data == json!({"paused":true})
                }),
        )
    }

    /// Verify the bytes of one immutable receipt and its corresponding event.
    fn read_action(
        &self,
        db: &Connection,
        id: &str,
    ) -> Result<Option<(crate::Receipt, Event)>, LabError> {
        let Some(receipt) = read_receipt(db, id)? else {
            return Ok(None);
        };
        let (raw, head): (String, String) = db
            .query_row(
                "SELECT event_json,head FROM events WHERE sequence=?1",
                [integer(receipt.sequence)?],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(storage)?;
        let event: Event = serde_json::from_str(&raw).map_err(storage)?;
        self.check_command(&event.command)?;
        require(
            event.sequence == receipt.sequence
                && receipt.command_id == id
                && event.command.command_id == id
                && event.generation == self.closed.generation
                && event_hash(raw.as_bytes()) == head
                && head == receipt.head
                && request_hash(&event.command)? == receipt.request_hash
                && event.request_hash == receipt.request_hash
                && event.outcome == receipt.outcome,
        )?;
        Ok(Some((receipt, event)))
    }

    fn check_action_row(
        &self,
        kind: &str,
        id: &str,
        event: &Event,
        row: &lab_core::Entity,
    ) -> Result<(), LabError> {
        require(
            row.kind == kind
                && row.key == format!("{kind}:{id}")
                && match kind {
                    "session" => row.data["session_id"] == self.session_id,
                    "investigation" => {
                        row.data["session_id"] == self.session_id
                            && row.data["investigation_id"] == id
                            && row.data["question"] == event.command.payload["question"]
                    }
                    "scientific_grant" => {
                        row.version == 1
                            && row.data["grant_id"] == id
                            && row.data["investigation_id"] == self.investigation_id
                            && row.data["active"] == true
                            && row.data["provider_disclosure"] == false
                            && row.data["artifact_sha256"] == self.export_sha256
                            && row.data["size_bytes"] == self.export_bytes
                    }
                    _ => false,
                },
        )
    }

    /// Authenticate the three contiguous records produced after the selected close
    /// and check that the original referenced export can still be read by its hash.
    /// The supervisor pins `completed` independently. Later changes to the current
    /// grant, policy or pause never change this historical fact. Current permissions
    /// and every successor event require their own checks before use.
    pub(crate) fn verify_completed_prefix(
        &self,
        db: &Connection,
        artifacts: &lab_artifacts::ArtifactStore,
        completed: &StoreInfo,
    ) -> Result<(), LabError> {
        self.verify_close(db)?;
        let tip = read_info(db)?;
        require(
            completed.schema_version == self.closed.schema_version
                && completed.generation == self.closed.generation
                && completed.sequence == self.closed.sequence + 3
                && tip.generation == completed.generation
                && tip.schema_version == completed.schema_version
                && tip.sequence >= completed.sequence
                && (tip.sequence != completed.sequence || tip == *completed),
        )?;
        let mut cursor = self.closed.clone();
        for (kind, id) in [
            ("session", &self.session_id),
            ("investigation", &self.investigation_id),
            ("scientific_grant", &self.grant_id()),
        ] {
            let (receipt, event) = self
                .read_action(db, id)?
                .ok_or_else(|| storage("missing completed episode action"))?;
            require(receipt.sequence == cursor.sequence + 1 && event.previous_head == cursor.head)?;
            let key = format!("{kind}:{id}");
            let mut rows = event.writes.iter().filter(|r| r.key == key);
            let row = rows
                .next()
                .ok_or_else(|| storage("missing historical episode write"))?;
            require(rows.next().is_none() && row.version == 1)?;
            self.check_action_row(kind, id, &event, row)?;
            cursor.sequence = receipt.sequence;
            cursor.head = receipt.head;
        }
        require(cursor == *completed)?;
        let raw = artifacts.read(&self.export_sha256).map_err(storage)?;
        self.check_object(&self.export_sha256, raw.len() as u64)
    }

    /// Previous receipts may already include an exact same-chat attachment. Validate
    /// the selected prefix as well as every event after the fence on each reopen.
    pub(crate) fn verify_suffix(
        &self,
        db: &Connection,
        tip: &StoreInfo,
    ) -> Result<usize, LabError> {
        self.verify_close(db)?;
        require(
            tip.generation == self.closed.generation
                && tip.schema_version == self.closed.schema_version
                && tip.sequence >= self.closed.sequence
                && tip.sequence - self.closed.sequence <= 3
                && read_entity(db, "lab:control")?
                    .is_some_and(|r| r.data == json!({"paused":true})),
        )?;
        let grant = self.grant_id();
        let ids = [&self.session_id, &self.investigation_id, &grant];
        let mut next = 0;
        let mut missing = false;
        let mut prior_sequence = 0;
        let mut cursor = self.closed.clone();
        for id in ids {
            let Some(receipt) = read_receipt(db, id)? else {
                missing = true;
                continue;
            };
            require(!missing)?;
            let (raw, head): (String, String) = db
                .query_row(
                    "SELECT event_json,head FROM events WHERE sequence=?1",
                    [integer(receipt.sequence)?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(storage)?;
            let event: Event = serde_json::from_str(&raw).map_err(storage)?;
            self.check_command(&event.command)?;
            let kind = ["session", "investigation", "scientific_grant"][next];
            let row = read_entity(db, &format!("{kind}:{id}"))?
                .ok_or_else(|| storage("selected episode entity missing"))?;
            require(
                row.kind == kind
                    && match kind {
                        "session" => row.data["session_id"] == self.session_id,
                        "investigation" => {
                            row.data["session_id"] == self.session_id
                                && row.data["investigation_id"] == *id
                                && row.data["question"] == event.command.payload["question"]
                        }
                        _ => {
                            row.version == 1
                                && row.data["grant_id"] == *id
                                && row.data["investigation_id"] == self.investigation_id
                                && row.data["active"] == true
                                && row.data["provider_disclosure"] == false
                                && row.data["artifact_sha256"] == self.export_sha256
                                && row.data["size_bytes"] == self.export_bytes
                        }
                    },
            )?;
            require(
                event.sequence == receipt.sequence
                    && event.command.command_id == *id
                    && event.generation == self.closed.generation
                    && receipt.sequence > prior_sequence
                    && event_hash(raw.as_bytes()) == head
                    && head == receipt.head
                    && request_hash(&event.command)? == receipt.request_hash
                    && event.outcome == receipt.outcome,
            )?;
            if receipt.sequence > self.closed.sequence {
                require(
                    receipt.sequence == cursor.sequence + 1 && event.previous_head == cursor.head,
                )?;
                cursor.sequence = receipt.sequence;
                cursor.head = head;
            }
            prior_sequence = receipt.sequence;
            next += 1;
        }
        require(cursor == *tip)?;
        Ok(next)
    }

    pub(crate) fn check_next(
        &self,
        c: &Envelope,
        db: &Connection,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        self.check_command(c)?;
        let step = self.verify_suffix(db, tip)?;
        require(
            ["session.create", "investigation.create", "science.grant"].get(step)
                == Some(&c.command_type.as_str()),
        )
    }

    fn check_object(&self, pin: &str, bytes: u64) -> Result<(), LabError> {
        require(pin == self.export_sha256 && bytes == self.export_bytes)
    }

    pub(crate) fn check_grant_evidence(
        &self,
        scientific: Option<&lab_core::science::Evidence>,
    ) -> Result<(), LabError> {
        match scientific {
            Some(lab_core::science::Evidence::Object(object)) => {
                self.check_object(&object.artifact_sha256, object.size_bytes)
            }
            _ => require(false),
        }
    }

    pub(crate) fn check_upload(
        &self,
        db: &Connection,
        pin: &str,
        bytes: u64,
    ) -> Result<(), LabError> {
        self.check_object(pin, bytes)?;
        require(self.verify_suffix(db, &read_info(db)?)? == 2)
    }
}

#[cfg(test)]
mod tests;

impl Store {
    pub fn post_campaign_episode(&self) -> Option<&PostCampaignEpisode> {
        self.post_campaign_episode.as_ref()
    }

    #[cfg(any(test, feature = "activation-test-fixtures", feature = "episode-test-fixtures"))]
    pub fn bind_generated_post_campaign_episode(
        &mut self,
        episode: PostCampaignEpisode,
    ) -> Result<(), LabError> {
        require(
            self.post_campaign_episode.is_none()
                && self.calibration_ticket.is_none()
                && (episode.closed.generation.starts_with("generated")
                    || episode.closed.generation.starts_with("disposable-")),
        )?;
        #[cfg(target_os = "linux")]
        require(!self.is_olmo_campaign_disk_clone())?;
        episode.verify_suffix(&self.connection, &self.info()?)?;
        self.post_campaign_episode = Some(episode);
        Ok(())
    }
}
