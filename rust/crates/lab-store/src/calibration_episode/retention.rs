//! Two owner-local scientific grants derived from an enrolled, completed pair of workers.
use super::*;
use lab_core::qwen_mounted_cpu::{channel, Pair, Role};

pub const MAX_PACKET: usize = (8 << 20) + (64 << 10) + 4096;
const SCHEMA: &str = "catechism-mounted-scientific-originals/1";

#[derive(Clone, Debug)]
pub struct Retention {
    pair: Pair,
    packet: CalibrationGrant,
    tokenizer: CalibrationGrant,
    sources: BTreeSet<String>,
}

impl Retention {
    pub fn grants(&self) -> [&CalibrationGrant; 2] {
        [&self.packet, &self.tokenizer]
    }

    pub fn allows_upload(&self, sha: &str, size: u64) -> bool {
        self.grants()
            .iter()
            .any(|g| g.sha256 == sha && g.size == size)
    }

    pub fn allows_command(&self, c: &Envelope) -> bool {
        let Some(grant) = self
            .grants()
            .into_iter()
            .find(|g| g.grant_id == c.command_id)
        else {
            return false;
        };
        let mut versions: BTreeMap<_, _> = self
            .sources
            .iter()
            .map(|source| (format!("scientific_grant:{source}"), 1))
            .collect();
        versions.insert(format!("scientific_grant:{}", grant.grant_id), 0);
        c.command_type == "science.grant"
            && c.schema_version == 2
            && c.expected_head.is_none()
            && c.preconditions == versions
            && c.payload
                == json!({"grant_id":grant.grant_id,"investigation_id":self.pair.investigation_id,
                "active":true,"artifact_sha256":grant.sha256,"source_grant_ids":self.sources,
                "provider_disclosure":false})
    }
}

impl Retention {
    pub fn select(
        generation: &str,
        owner: &str,
        sources: BTreeSet<String>,
        packet: &[u8],
        public_tokenizer: &[u8],
    ) -> Result<Self, LabError> {
        require(!packet.is_empty() && packet.len() <= MAX_PACKET && sources.len() == 3)?;
        let doc: Value = serde_json::from_slice(packet).map_err(storage)?;
        let contents = doc
            .as_object()
            .ok_or_else(|| storage("invalid scientific export"))?;
        require(
            contents.len() == 4
                && doc["schema"] == SCHEMA
                && doc["calibrate"].is_object()
                && doc["verify"].is_object(),
        )?;
        let pair: Pair = serde_json::from_value(doc["pair"].clone()).map_err(storage)?;
        let (_, attempt) = pair.ids(Role::Calibrate)?;
        require(pair.generation == generation && pair.investigation_id == owner)?;
        let manifest: Value = serde_json::from_slice(channel::MANIFEST_BYTES).map_err(storage)?;
        let tokenizer = manifest["files"]
            .as_array()
            .ok_or_else(|| storage("missing pinned model manifest"))?
            .iter()
            .find(|row| row["path"] == "tokenizer.json")
            .ok_or_else(|| storage("missing public tokenizer"))?;
        require(
            tokenizer["sha256"] == sagrada_lab::sha256(public_tokenizer)
                && tokenizer["size_bytes"] == public_tokenizer.len() as u64,
        )?;
        let mut tagged =
            lab_core::canonical_record_bytes(&json!({"schema":"catechism-mounted-tokenizer/1",
            "investigation_id":pair.investigation_id,"attempt_id":attempt}))?;
        tagged.push(b'\n');
        tagged.extend_from_slice(public_tokenizer);
        let bind = |role: &str, bytes: &[u8]| -> Result<CalibrationGrant, LabError> {
            Ok(CalibrationGrant {
                grant_id: id(role, &[&pair.investigation_id, &attempt])?,
                sha256: sagrada_lab::sha256(bytes),
                size: bytes.len() as u64,
            })
        };
        Ok(Self {
            packet: bind("mounted-originals", packet)?,
            tokenizer: bind("mounted-tokenizer", &tagged)?,
            sources,
            pair,
        })
    }

    fn check_originals(&self, cold: &[u8], numeric: &[u8]) -> Result<(), LabError> {
        require(
            !cold.is_empty()
                && cold.len() <= 65536
                && !numeric.is_empty()
                && numeric.len() <= 8 << 20,
        )?;
        let pair = lab_core::canonical_record_bytes(&json!(self.pair))?;
        // Preserve the worker's exact floating-point spelling inside its original document.
        let packet = [
            b"{\"calibrate\":".as_slice(),
            numeric,
            b",\"pair\":",
            &pair,
            b",\"schema\":\"catechism-mounted-scientific-originals/1\",\"verify\":",
            cold,
            b"}",
        ]
        .concat();
        require(
            self.packet.sha256 == sagrada_lab::sha256(&packet)
                && self.packet.size == packet.len() as u64,
        )
    }
}

impl CalibrationScope {
    pub fn with_mounted_evidence(
        mut self,
        packet: &[u8],
        public_tokenizer: &[u8],
    ) -> Result<Self, LabError> {
        let mounted = self
            .selected_cpu()
            .ok_or_else(|| storage("no selected mounted workers"))?;
        require(self.retention.is_none())?;
        let sources = self.input_grants()[..3]
            .iter()
            .map(|g| g.grant_id.clone())
            .collect();
        self.retention = Some(Retention::select(
            &mounted.generation,
            &mounted.investigation_id,
            sources,
            packet,
            public_tokenizer,
        )?);
        Ok(self)
    }

    pub fn retained_mounted(&self) -> Option<&Retention> {
        self.retention.as_ref()
    }
}

pub struct Access {
    pub session: String,
    pub investigation: String,
    pub entity_keys: BTreeSet<String>,
    pub receipts: BTreeSet<String>,
    pub evidence: BTreeSet<String>,
    pub retention: Retention,
}

impl Store {
    /// Freeze the ordinary client's exact read set from the authoritative native receipts and originals.
    pub fn mounted_evidence_access(&self) -> Result<Access, LabError> {
        let scope = self
            .calibration_scope()
            .ok_or_else(|| storage("missing calibration owner"))?;
        let selection = scope
            .selected_cpu()
            .ok_or_else(|| storage("missing worker selection"))?;
        let retention = scope
            .retained_mounted()
            .ok_or_else(|| storage("missing scientific enrollment"))?;
        let control = self
            .entity("lab:control")?
            .ok_or_else(|| storage("missing admission state"))?;
        require(control.data["paused"] == true)?;
        let mut entity_keys = BTreeSet::from([
            format!("investigation:{}", scope.investigation_id()),
            format!("execution:{}", lab_core::qwen_volume::EXECUTION),
        ]);
        let mut receipts = BTreeSet::new();
        let mut original_outputs = Vec::new();
        let mut last_collect = 0;
        for role in [Role::Verify, Role::Calibrate] {
            let (exec, attempt) = retention.pair.ids(role)?;
            let status = self.qwen_cpu_read(selection, role, "status")?;
            require(
                status["pair"] == json!(retention.pair)
                    && status["execution_id"] == exec
                    && status["attempt_id"] == attempt
                    && status["attempt_status"] == "completed",
            )?;
            let start = self.qwen_cpu_read(selection, role, "receipt-consume")?;
            let end = self.qwen_cpu_read(selection, role, "receipt-collect")?;
            let sid = start["command_id"]
                .as_str()
                .ok_or_else(|| storage("missing start receipt"))?;
            let cid = end["command_id"]
                .as_str()
                .ok_or_else(|| storage("missing collection receipt"))?;
            let seq = start["sequence"]
                .as_u64()
                .ok_or_else(|| storage("missing start sequence"))?;
            let collected = end["sequence"]
                .as_u64()
                .ok_or_else(|| storage("missing collection sequence"))?;
            require(
                seq > last_collect
                    && seq < collected
                    && end["outcome"]["scientific_claim"] == false
                    && start["outcome"]["attempt_id"] == attempt
                    && end["outcome"]["attempt_id"] == attempt
                    && start["outcome"]["execution_id"] == exec
                    && end["outcome"]["execution_id"] == exec,
            )?;
            last_collect = collected;
            entity_keys.extend([
                format!("execution:{exec}"),
                format!("attempt:{attempt}"),
                format!("{}:{cid}", channel::TERMINAL),
            ]);
            receipts.extend([sid.to_owned(), cid.to_owned()]);
            original_outputs.push(self.qwen_cpu_result_bytes(selection, role)?);
        }
        retention.check_originals(&original_outputs[0], &original_outputs[1])?;
        let mut evidence = retention.sources.clone();
        for input in &scope.input_grants()[..3] {
            let grant = self.episode_evidence(
                &selection.generation,
                scope.session_id(),
                scope.investigation_id(),
                &input.grant_id,
                1,
            )?;
            require(grant.artifact_sha256 == input.sha256 && grant.size_bytes == input.size)?;
            let original = self
                .artifacts()
                .read(&grant.artifact_sha256)
                .map_err(storage)?;
            require(
                original.len() as u64 == input.size
                    && sagrada_lab::sha256(&original) == input.sha256,
            )?;
        }
        for grant in retention.grants() {
            if let Some(r) = self.receipt(&grant.grant_id)? {
                require(
                    r.sequence > last_collect
                        && r.outcome
                            == json!({"entity_key":format!("scientific_grant:{}",grant.grant_id),"version":1}),
                )?;
            }
            receipts.insert(grant.grant_id.clone());
            evidence.insert(grant.grant_id.clone());
        }
        entity_keys.extend(evidence.iter().map(|id| format!("scientific_grant:{id}")));
        Ok(Access {
            session: scope.session_id().to_owned(),
            investigation: scope.investigation_id().to_owned(),
            entity_keys,
            receipts,
            evidence,
            retention: retention.clone(),
        })
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn fixture(public: &[u8]) -> (Retention, Vec<u8>, Vec<u8>) {
        let owner = "test-investigation";
        let pair = json!({"schema":"catechism-qwen-mounted-pair/1","decision_sha256":lab_core::qwen_mounted_cpu::DECISION,
            "generation":"test-generation","investigation_id":owner,"volume_id":"vo-XXXXXXXXXXXXXXXXXXXXXX",
            "seed_original_sha256":"f".repeat(64)});
        let cold = br#"{"checked":9}"#.to_vec();
        // This numeric spelling is intentionally different from some JSON serializers' normalization.
        let numeric = br#"{"score":1e-06}"#.to_vec();
        let raw = [
            b"{\"calibrate\":".as_slice(),
            &numeric,
            b",\"pair\":",
            &lab_core::canonical_record_bytes(&pair).unwrap(),
            b",\"schema\":\"catechism-mounted-scientific-originals/1\",\"verify\":",
            &cold,
            b"}",
        ]
        .concat();
        let sources = BTreeSet::from(["grant-1".into(), "grant-2".into(), "grant-3".into()]);
        assert!(Retention::select("wrong", owner, sources.clone(), &raw, public).is_err());
        assert!(
            Retention::select("test-generation", "other", sources.clone(), &raw, public).is_err()
        );
        assert!(Retention::select(
            "test-generation",
            owner,
            sources.clone(),
            &raw,
            b"other tokenizer"
        )
        .is_err());
        let selection = Retention::select("test-generation", owner, sources, &raw, public).unwrap();
        (selection, cold, numeric)
    }

    fn tokenizer() -> Vec<u8> {
        std::fs::read(Path::new(
            &std::env::var_os("CATECHISM_PUBLIC_TOKENIZER")
                .expect("provide the pinned public tokenizer"),
        ))
        .unwrap()
    }

    #[test]
    #[ignore = "requires the content-checked public tokenizer"]
    fn retention_rejects_wrong_originals_and_preserves_output_bytes() {
        let (s, cold, numeric) = fixture(&tokenizer());
        s.check_originals(&cold, &numeric).unwrap();
        assert!(s.check_originals(&numeric, &cold).is_err());
        assert!(s.check_originals(&cold, br#"{"score":0.000001}"#).is_err());
        assert!(s.allows_upload(&s.packet.sha256, s.packet.size));
        assert!(s.allows_upload(&s.tokenizer.sha256, s.tokenizer.size));
        assert!(!s.allows_upload(&s.tokenizer.sha256, s.tokenizer.size - 1));
        assert!(!s.allows_upload(&sagrada_lab::sha256(&tokenizer()), 7031645));
    }

    #[test]
    #[ignore = "requires the content-checked public tokenizer"]
    fn scope_accepts_only_two_owner_local_grants_with_exact_parents() {
        let (s, _, _) = fixture(&tokenizer());
        for g in s.grants() {
            let mut pre = BTreeMap::from([
                ("scientific_grant:grant-1".to_string(), 1),
                ("scientific_grant:grant-2".into(), 1),
                ("scientific_grant:grant-3".into(), 1),
            ]);
            pre.insert(format!("scientific_grant:{}", g.grant_id), 0);
            let c = Envelope {
                schema_version: 2,
                expected_head: None,
                command_type: "science.grant".into(),
                command_id: g.grant_id.clone(),
                preconditions: pre,
                payload: json!({"grant_id":g.grant_id,
                "investigation_id":s.pair.investigation_id,"artifact_sha256":g.sha256,"active":true,
                "provider_disclosure":false,"source_grant_ids":["grant-1","grant-2","grant-3"]}),
            };
            assert!(s.allows_command(&c));
            for (key, value) in [
                ("investigation_id", json!("another")),
                ("active", json!(false)),
                ("provider_disclosure", json!(true)),
                ("artifact_sha256", json!("f".repeat(64))),
                ("source_grant_ids", json!(["grant-1", "grant-2"])),
                ("grant_id", json!("other")),
                ("extra", json!(1)),
            ] {
                let mut changed = c.clone();
                changed.payload[key] = value;
                assert!(!s.allows_command(&changed));
            }
            let mut changed = c.clone();
            changed.preconditions.remove("scientific_grant:grant-2");
            assert!(!s.allows_command(&changed));
            changed = c.clone();
            changed.command_type = "lab.pause".into();
            assert!(!s.allows_command(&changed));
        }
    }
}
