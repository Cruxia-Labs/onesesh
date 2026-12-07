//! Authority selected by the private Ohio startup. Byte pins identify the
//! generated proposal and historical episode separately from any later job.
use crate::{post_campaign_episode::PostCampaignEpisode, storage, Store, StoreInfo};
use lab_core::{validate_envelope, Envelope, LabError};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const PLAN: &str = "b80bcc0c77f10259d160b6d5e8e955e905dc7a6471bc72f921ae4f6646c3f515";
const SCOPE: &str = lab_core::catechism_calibration::custody::PUBLIC_SCOPE_SHA256;
const GRANTS: &str = "2f46ace148fe43536eac8878aefbc4e85c45a78ea0094238b6f3bccf7f6915a6";
const ORIGINAL: &str = "8af8168f48f4867ac42374015de8ed39a22206d45bacb30eded78aeb830a3844";
const HEAD: &str = "6c1d035403e078d1110803ca9afc325e9754ea76834cbd79956f5a7c417c6236";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CalibrationGrant {
    pub grant_id: String,
    pub sha256: String,
    pub size: u64,
}

#[derive(Clone, Debug)]
pub struct CalibrationScope {
    retention: Option<retention::Retention>,
    original: PostCampaignEpisode,
    plan: Value,
    scope_id: String,
    scope_document: Value,
    preparation: Option<Preparation>,
    retained_prefix: Option<(Box<CalibrationScope>, StoreInfo)>,
    volume_scope: Option<lab_core::qwen_volume::Scope>,
    mounted_cpu: Option<lab_core::qwen_mounted_cpu::channel::Scope>,
    disposition_proof: Option<String>,
    precreate_proof: Option<String>,
    #[cfg(target_os="linux")]
    authority: Option<crate::activation::calibration_operating::Authority>,
    grants: Vec<CalibrationGrant>,
    read_keys: BTreeSet<String>,
}

fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Conflict(
            "outside selected calibration episode".into(),
        ))
    }
}

fn pinned(raw: &[u8], pin: &str) -> Result<Value, LabError> {
    require(sagrada_lab::sha256(raw) == pin)?;
    let value = lab_core::decode_record_json(raw)?;
    require(lab_core::canonical_bytes(&value)? == raw)?;
    Ok(value)
}

fn id(kind: &str, parts: &[&str]) -> Result<String, LabError> {
    let v: Vec<&str> = ["catechism-codex/1", kind]
        .into_iter()
        .chain(parts.iter().copied())
        .collect();
    Ok(format!(
        "cx-{kind}-{}",
        sagrada_lab::sha256(&serde_json::to_vec(&v).map_err(storage)?)
    ))
}

impl CalibrationScope {
    /// Accept only the byte identities of the frozen proposal and its verified source.
    /// This constructor selects no ticket, operating policy, or allowance.
    pub fn from_inputs(
        original: PostCampaignEpisode,
        plan: &[u8],
        scope: &[u8],
        input_grants: &[u8],
        specification: &[u8],
        instrument: &[u8],
        request: &[u8],
    ) -> Result<Self, LabError> {
        let orig = lab_core::canonical_bytes(&serde_json::to_value(&original).map_err(storage)?)?;
        require(sagrada_lab::sha256(&orig) == ORIGINAL)?;
        let plan_size = plan.len() as u64;
        let plan = pinned(plan, PLAN)?;
        let scope = pinned(scope, SCOPE)?;
        let input_grants = pinned(input_grants, GRANTS)?;
        let inv = plan["investigation_id"]
            .as_str()
            .ok_or_else(|| storage("missing selected investigation"))?;
        require(
            plan["session_id"] == original.session_id
                && plan["generation"] == original.closed.generation
                && scope["investigation_id"] == inv
                && scope["plan_sha256"] == PLAN
                && plan["maximum_attempts"] == 1
                && plan["maximum_reservation_nano_usd"] == 2_290_000_000_i64,
        )?;
        let mut grants = Vec::with_capacity(4);
        for (role, raw) in [
            ("specification", specification),
            ("instrument", instrument),
            ("request", request),
        ] {
            let key = format!("{role}_sha256");
            let pin = sagrada_lab::sha256(raw);
            let grant_id = id("fork-source", &[inv, role, &pin])?;
            require(
                plan[&key] == pin
                    && scope["entries"][0][&key] == pin
                    && input_grants[&key] == grant_id,
            )?;
            grants.push(CalibrationGrant {
                grant_id,
                sha256: pin,
                size: raw.len() as u64,
            });
        }
        grants.push(CalibrationGrant {
            grant_id: id("fork-source", &[inv, "coordination-plan", PLAN])?,
            sha256: PLAN.into(),
            size: plan_size,
        });
        let scope_id = format!("cx-calibration-scope-{SCOPE}");
        let attempt = plan["attempt_id"]
            .as_str()
            .ok_or_else(|| storage("missing selected attempt"))?;
        let run = plan["execution_id"]
            .as_str()
            .ok_or_else(|| storage("missing selected execution"))?;
        let collection = lab_core::calibration_collection::collection_id(attempt)?;
        let mut read_keys = BTreeSet::from([
            format!("session:{}", original.session_id),
            format!("investigation:{}", original.investigation_id),
            format!("scientific_grant:{}", original.grant_id()),
            format!("investigation:{inv}"),
            format!("execution_scope:{scope_id}"),
            format!("execution:{run}"),
            format!("attempt:{attempt}"),
            format!("catechism_calibration_collection:{collection}"),
        ]);
        for g in &grants {
            read_keys.insert(format!("scientific_grant:{}", g.grant_id));
        }
        for role in ["result", "transport_proof"] {
            read_keys.insert(format!(
                "scientific_grant:cx-calibration-{role}-{}",
                sagrada_lab::sha256(attempt.as_bytes())
            ));
        }
        for phase in ["create", "task", "status"] {
            read_keys.insert(lab_core::sandbox::phase_key(attempt, phase)?);
        }
        for role in ["manifest", "tokenizer", "readback"] {
            read_keys.insert(format!(
                "scientific_grant:{}",
                id(&format!("external-calibration-{role}"), &[inv, attempt])?
            ));
        }
        Ok(Self {
            original,
            plan,
            scope_id,
            scope_document: scope,
            preparation: None,
            retained_prefix: None,
            volume_scope: None,mounted_cpu:None,retention:None,
            disposition_proof: None,
            precreate_proof: None,
            #[cfg(target_os="linux")]
            authority: None,
            grants,
            read_keys,
        })
    }

    pub fn with_volume_scope(mut self,scope:lab_core::qwen_volume::Scope)->Result<Self,LabError>{
        scope.validate()?;
        require(self.attempt_id()==lab_core::qwen_volume::ATTEMPT && self.volume_scope.is_none()
          && self.precreate_proof.is_none() && scope.decision_sha256==crate::qwen_volume::DECISION)?;
        self.volume_scope=Some(scope);Ok(self)
    }
    pub fn with_mounted_cpu(mut self,s:lab_core::qwen_mounted_cpu::channel::Scope)->Result<Self,LabError>{
        s.pin()?;require(self.volume_scope.as_ref().is_some_and(|v|v.pin().ok()==Some(s.volume_scope_sha256.clone()) && s.until_unix_seconds<=v.retire_at_unix_seconds)
           && self.investigation_id()==s.investigation_id && self.mounted_cpu.is_none())?;
        self.mounted_cpu=Some(s);Ok(self)
    }
    pub fn selected_cpu(&self)->Option<&lab_core::qwen_mounted_cpu::channel::Scope>{self.mounted_cpu.as_ref()}
    pub fn selected_volume(&self)->Option<&lab_core::qwen_volume::Scope>{self.volume_scope.as_ref()}
    pub fn session_id(&self) -> &str {
        &self.original.session_id
    }
    pub fn investigation_id(&self) -> &str {
        self.plan["investigation_id"].as_str().expect("pinned plan")
    }
    pub fn original_session_id(&self) -> &str {
        &self.original.session_id
    }
    pub fn original_investigation_id(&self) -> &str {
        &self.original.investigation_id
    }
    pub fn original_grant_id(&self) -> String {
        self.original.grant_id()
    }
    pub fn scope_id(&self) -> &str {
        &self.scope_id
    }
    pub fn execution_id(&self) -> &str {
        self.plan["execution_id"].as_str().expect("pinned plan")
    }
    pub fn attempt_id(&self) -> &str {
        self.preparation.as_ref().map(|p|p.ticket.attempt_id.as_str())
            .unwrap_or_else(||self.plan["attempt_id"].as_str().expect("pinned plan"))
    }
    fn add_replacement_read_keys(&mut self, original: &lab_core::calibration_admission::Ticket, successor: &lab_core::calibration_admission::Ticket) -> Result<(), LabError> {
        let attempt=&successor.attempt_id;
        for k in ["attempt","operating_policy_use"] { self.read_keys.insert(format!("{k}:{attempt}")); }
        self.read_keys.insert(format!("{}:{}", lab_core::calibration_disposition::KIND, original.attempt_id));
        self.read_keys.insert(format!("{}:{attempt}", lab_core::calibration_disposition::KIND));
        for phase in ["create","task","status"] { self.read_keys.insert(lab_core::sandbox::phase_key(attempt, phase)?); }
        self.read_keys.insert(format!("{}:{}",lab_core::calibration_collection::KIND,lab_core::calibration_collection::collection_id(attempt)?));
        for role in ["result","transport_proof"] { self.read_keys.insert(format!("scientific_grant:cx-calibration-{role}-{}",sagrada_lab::sha256(attempt.as_bytes()))); }
        let inv=self.investigation_id().to_owned();
        for role in ["manifest","tokenizer","readback"] { self.read_keys.insert(format!("scientific_grant:{}",id(&format!("external-calibration-{role}"),&[&inv,attempt])?)); }
        Ok(())
    }
    pub fn budget_id(&self) -> &str {
        self.plan["budget_id"].as_str().expect("pinned plan")
    }
    pub fn input_grants(&self) -> &[CalibrationGrant] {
        &self.grants
    }
    pub fn completed_prefix(&self) -> StoreInfo {
        StoreInfo {
            schema_version: self.original.closed.schema_version,
            generation: self.original.closed.generation.clone(),
            sequence: 1543,
            head: HEAD.into(),
        }
    }

    /// Retain the predecessor's command selection only for verifying records
    /// through an identified stopped head. Live commands use the new selection.
    pub fn with_retained_preparation(
        mut self,
        old: Preparation,
        boundary: StoreInfo,
    ) -> Result<Self, LabError> {
        let origin = self.completed_prefix();
        require(self.preparation.is_none() && self.retained_prefix.is_none()
            && boundary.generation == origin.generation && boundary.schema_version == origin.schema_version
            && boundary.sequence > origin.sequence)?;
        lab_core::validate_digest(&boundary.head)?;
        let prior = self.clone().with_preparation(old)?;
        self.retained_prefix = Some((Box::new(prior), boundary));
        Ok(self)
    }

    /// Only the private deployment descriptor selects proof for its enrolled attempt.
    pub fn with_disposition_proof(mut self, pin: String) -> Result<Self, LabError> {
        lab_core::validate_digest(&pin)?;
        self.disposition_proof = Some(pin);
        Ok(self)
    }

    /// The second retained segment covers the first replacement and its
    /// settlement. It can validate receipts and never admits new work.
    pub fn with_settled_replacement_prefix(mut self, previous: Preparation, proof: String, cut: StoreInfo) -> Result<Self,LabError> {
        let (_,first)=self.retained_prefix.as_ref().ok_or_else(||storage("missing original preparation boundary"))?;
        require(self.preparation.is_none() && self.precreate_proof.is_none() && cut.generation==first.generation
            && cut.schema_version==first.schema_version && cut.sequence>first.sequence
            && previous.replacement.as_ref().is_some_and(|v|v.selection.predecessor.is_none()))?;
        lab_core::validate_digest(&cut.head)?;
        let historical=self.clone().with_preparation(previous)?.with_precreate_proof(proof)?;
        self.retained_prefix=Some((Box::new(historical),cut));
        Ok(self)
    }

    pub fn with_precreate_proof(mut self, pin: String) -> Result<Self, LabError> {
        lab_core::validate_digest(&pin)?;
        let retained = self.retained_prefix.as_ref().ok_or_else(||storage("missing original disposition history"))?;
        let selected = self.preparation.as_ref().and_then(|p|p.replacement.as_ref()).ok_or_else(||storage("missing disposed replacement"))?;
        require(retained.0.attempt_id()==selected.original_ticket.attempt_id
            && self.disposition_proof.as_ref()==Some(&selected.selection.disposition_proof_sha256)
            && self.disposition_proof.as_ref()!=Some(&pin))?;
        self.precreate_proof = Some(pin);
        Ok(self)
    }
    pub fn accounting_only(&self) -> bool { self.precreate_proof.is_some() }

    pub fn is_replacement_attempt(&self) -> bool {
        self.preparation.as_ref().and_then(|p|p.replacement.as_ref()).is_some()
    }

    pub fn disposition_proof(&self, investigation: &str, attempt: &str) -> Option<&str> {
        if investigation != self.investigation_id() { return None; }
        if self.plan["attempt_id"] == attempt {
            self.disposition_proof.as_deref()
        } else if self.attempt_id()==attempt {
            self.precreate_proof.as_deref()
        } else { None }
    }
    pub(crate) fn proof_inputs(&self)->Result<[Vec<u8>;4],LabError>{
        let pins=serde_json::json!({"specification_sha256":self.grants[0].grant_id,"instrument_sha256":self.grants[1].grant_id,
            "request_sha256":self.grants[2].grant_id});
        Ok([lab_core::canonical_bytes(&serde_json::to_value(&self.original).map_err(storage)?)?,
            lab_core::canonical_bytes(&self.plan)?,lab_core::canonical_bytes(&self.scope_document)?,lab_core::canonical_bytes(&pins)?])
    }
    pub(crate) fn original_episode(&self) -> &PostCampaignEpisode {
        &self.original
    }
    pub fn check_entity_key(&self, key: &str) -> Result<(), LabError> {
        require(self.read_keys.contains(key))
    }
    pub fn check_receipt_id(&self, id: &str) -> Result<(), LabError> {
        if self.selected_volume().is_some() && (id==lab_core::qwen_volume::FUND_ID ||
           [lab_core::qwen_volume::Operation::Create,lab_core::qwen_volume::Operation::Seed,lab_core::qwen_volume::Operation::Retire]
             .into_iter().any(|op| ["intent","consume","observe"].iter().any(|v|op.id(v)==id))) {return Ok(());}
        if let Some((prior, _)) = &self.retained_prefix {
            if prior.check_receipt_id(id).is_ok() {
                return Ok(());
            }
        }
        for (pin, replacement, attempt) in [
            (&self.disposition_proof, false, self.plan["attempt_id"].as_str().expect("pinned plan")),
            (&self.precreate_proof, true, self.attempt_id()),
        ] {
            if pin.is_some() {
                for kind in lab_core::calibration_disposition::command_types(replacement) {
                    if id == lab_core::calibration_disposition::command_id(kind, attempt)? { return Ok(()); }
                }
            }
        }
        if let Some(p)=self.preparation.as_ref(){
            let t=&p.ticket;
            let h=t.digest()?;
            let tail=sagrada_lab::sha256(self.attempt_id().as_bytes());
            if let Some(v)=&p.replacement {
                let replacement=v.selection.prepare(&v.original_ticket,t,&"0".repeat(64))?;
                if id==replacement.command_id {return Ok(());}
            }
            if self.preparation_steps().iter().any(|s|s.command_id==id)
                || ["submit","claim","start"].iter().any(|s|id==format!("calibration-{h}-{s}"))
                || ["task","status"].iter().any(|s|id==format!("calibration-{s}-{tail}"))
                || id==lab_core::calibration_collection::collection_id(self.attempt_id())? {return Ok(());}
        }
        require(
            id == self.original.session_id
                || id == self.original.investigation_id
                || id == self.original.grant_id()
                || id == self.investigation_id()
                || self.grants.iter().any(|g| g.grant_id == id),
        )
    }
    pub fn check_upload(&self, sha: &str, size: u64) -> Result<(), LabError> {
        if self.retention.as_ref().is_some_and(|r| r.allows_upload(sha,size)) {return Ok(());}
        require(
            self.grants
                .iter()
                .any(|g| g.sha256 == sha && g.size == size),
        )
    }
    pub fn check_command(&self, c: &Envelope) -> Result<(), LabError> {
        validate_envelope(c)?;
        if self.retention.as_ref().is_some_and(|r| r.allows_command(c)) {return Ok(());}
        if self.original.check_command(c).is_ok() {
            return Ok(());
        }
        require(c.expected_head.is_none() && c.schema_version == 2)?;
        if c.command_type == "investigation.create" {
            return require(
                c.command_id == self.investigation_id()
                    && c.preconditions.is_empty()
                    && c.payload
                        == json!({"investigation_id":self.investigation_id(),"session_id":self.session_id(),"question":self.plan["question"]}),
            );
        }
        require(c.command_type == "science.grant")?;
        let g = self
            .grants
            .iter()
            .find(|g| g.grant_id == c.command_id)
            .ok_or_else(|| storage("unselected grant"))?;
        let mut parents = vec![];
        let mut pre = BTreeMap::from([(format!("scientific_grant:{}", g.grant_id), 0)]);
        if g.sha256 == PLAN {
            for parent in &self.grants[..3] {
                parents.push(&parent.grant_id);
                pre.insert(format!("scientific_grant:{}", parent.grant_id), 1);
            }
            parents.sort();
        }
        require(
            c.preconditions == pre
                && c.payload
                    == json!({"grant_id":g.grant_id,
            "investigation_id":self.investigation_id(),"active":true,"artifact_sha256":g.sha256,
            "source_grant_ids":parents,"provider_disclosure":false}),
        )
    }
}

impl Store {
    pub fn calibration_scope(&self) -> Option<&CalibrationScope> {
        self.calibration_episode.as_ref()
    }
}

impl CalibrationScope {
    pub(crate) fn check_new(
        &self,
        c: &Envelope,
        db: &rusqlite::Connection,
        info: &StoreInfo,
    ) -> Result<(), LabError> {
        require(info.generation == self.original.closed.generation && info.sequence >= 1543)?;
        if let Some(proof) = &self.precreate_proof {
            require(lab_core::calibration_disposition::is_precreate(&c.command_type)
                && c.payload["proof_sha256"].as_str()==Some(proof.as_str()))?;
        }
        self.check_authoritative_command(c)?;
        require(self.original.check_command(c).is_err())?;
        if c.command_type == "science.grant" {
            let row =
                crate::read_entity(db, &format!("investigation:{}", self.investigation_id()))?
                    .ok_or_else(|| {
                        storage("calibration investigation must exist before proposal grants")
                    })?;
            require(row.data["session_id"] == self.session_id())?;
        }
        Ok(())
    }

    /// First verify the exact irreversible campaign/episode prefix. Validate
    /// each successor command separately, even when the prefix itself is intact.
    pub(crate) fn check_suffix(
        &self,
        db: &rusqlite::Connection,
        artifacts: &lab_artifacts::ArtifactStore,
        private: &lab_artifacts::ArtifactStore,
        archives: &lab_artifacts::ArchiveStore,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        let mut cut = self.completed_prefix();
        // Activation replay also validates preparations in isolation. The live
        // opener additionally requires both complete, verified history cuts.
        if let Some(selection)=self.preparation.as_ref().and_then(|p|p.replacement.as_ref()).map(|v|&v.selection) {
            if let Some(previous)=&selection.predecessor {
                let (prior,_)=self.retained_prefix.as_ref().ok_or_else(||storage("missing settled predecessor prefix"))?;
                require(prior.preparation.as_ref().is_some_and(|p|p.ticket==previous.ticket)
                    && prior.precreate_proof.as_ref()==Some(&selection.disposition_proof_sha256))?;
            }
        }
        if let Some((prior, boundary)) = &self.retained_prefix {
            require(tip.sequence >= boundary.sequence)?;
            prior.check_suffix(db, artifacts, private, archives, boundary)?;
            if let Some(selection)=self.preparation.as_ref().and_then(|p|p.replacement.as_ref()).map(|v|&v.selection) {
                if let Some(previous)=&selection.predecessor {
                    let id=lab_core::calibration_disposition::command_id(lab_core::calibration_disposition::SETTLE_PRECREATE,&previous.ticket.attempt_id)?;
                    let (settlement,_) = crate::sandbox::calibration_collection::committed(db,&id,&tip.generation,boundary.sequence)?;
                    require(settlement.payload["proof_sha256"]==selection.disposition_proof_sha256
                        && settlement.payload["zero_charge_sha256"]==selection.zero_charge_sha256)?;
                }
            }
            cut = boundary.clone();
        } else {
            self.original.verify_completed_prefix(db, artifacts, &cut)?;
        }
        require(
            tip.generation == cut.generation
                && tip.sequence >= cut.sequence
                && tip.schema_version == cut.schema_version,
        )?;
        let predecessor = if self.retained_prefix.is_none() {
            predecessor::verified(self, db, private, archives, tip)?
        } else {
            None
        };
        let mut q = db
            .prepare("SELECT event_json,head FROM events WHERE sequence>?1 AND sequence<=?2 ORDER BY sequence")
            .map_err(storage)?;
        let mut rs = q.query([crate::integer(cut.sequence)?, crate::integer(tip.sequence)?]).map_err(storage)?;
        while let Some(row) = rs.next().map_err(storage)? {
            let raw: String = row.get(0).map_err(storage)?;
            let head: String = row.get(1).map_err(storage)?;
            let e: crate::Event = serde_json::from_str(&raw).map_err(storage)?;
            let historical = predecessor.as_ref().map(|p| p.verify_at(e.sequence, &e.command)).transpose()?.unwrap_or(false);
            if !historical { self.check_authoritative_command(&e.command)?; }
            require(self.original.check_command(&e.command).is_err())?;
            let receipt = crate::read_receipt(db, &e.command.command_id)?
                .ok_or_else(|| storage("missing calibration receipt"))?;
            require(
                e.sequence == cut.sequence + 1
                    && e.previous_head == cut.head
                    && e.generation == cut.generation
                    && crate::event_hash(raw.as_bytes()) == head
                    && receipt.sequence == e.sequence
                    && receipt.head == head
                    && receipt.outcome == e.outcome
                    && receipt.request_hash == e.request_hash
                    && lab_core::request_hash(&e.command)? == e.request_hash,
            )?;
            cut.sequence = e.sequence;
            cut.head = head;
        }
        require(cut == *tip)
    }
}

#[cfg(any(target_os = "linux", test))]
pub(crate) mod history;

#[cfg(test)]
mod tests;

pub mod retention;
mod commands;
mod preparation;
mod predecessor;
pub use preparation::{Preparation, PreparationStep};
