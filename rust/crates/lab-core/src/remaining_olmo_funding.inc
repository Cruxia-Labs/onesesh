/// Immutable references to the exact predecessor and its independent inspector
/// result. They are carried by the new opening only; old event bytes stay V1.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptAnchor {
    pub command_id: String,
    pub sequence: u64,
    pub head: String,
    pub request_hash: String,
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemainingSource {
    pub predecessor_epoch_sha256: String,
    pub closed_control_version: u64,
    pub closed: ReceiptAnchor,
    pub inspector: ReceiptAnchor,
    pub result_sha256: String,
    #[serde(default, skip_serializing_if="Option::is_none")]
    pub carried_parent: Option<CarriedParent>,
}
impl RemainingSource {
    pub fn cut(&self) -> &ReceiptAnchor {
        if self.inspector.sequence > self.closed.sequence { &self.inspector } else { &self.closed }
    }
    fn check(&self) -> Result<(),LabError> {
        for pin in [&self.predecessor_epoch_sha256,&self.result_sha256,&self.closed.head,
                    &self.closed.request_hash,&self.inspector.head,&self.inspector.request_hash] {
            crate::validate_digest(pin)?;
        }
        let ids = Ids::new(Role::Inspector)?;
        use sha2::Digest;
        let original = format!("olmo-readback-{:x}", sha2::Sha256::digest(ids.start.as_bytes()));
        require(self.inspector.command_id == original && self.closed.command_id == format!("olmo-epoch-{}-close",self.predecessor_epoch_sha256)
            && self.closed.sequence > 0 && self.inspector.sequence > 0 && self.closed.sequence != self.inspector.sequence
            && self.closed.head != self.inspector.head && self.closed_control_version > 0
            && self.closed_control_version.checked_add(2).is_some() && self.cut().sequence.checked_add(1).is_some(),
            "invalid predecessor close or inspector reference")
    }
}
impl Opening {
    pub fn validate_remaining(&self) -> Result<&RemainingSource,LabError> {
        let proof = self.remaining.as_ref().ok_or_else(|| crate::invalid("remaining source missing"))?;
        proof.check()?;
        crate::validate_digest(&self.owner_grant_sha256)?;
        crate::validate_digest(&self.role_window_sha256)?;
        let schema = if let Some(carry) = &proof.carried_parent {
            self.check_parent_resume(proof,carry)?;
            "olmo-after-claimed-parent/1"
        } else { "olmo-after-inspector/1" };
        require(self.schema == schema
            && self.activation_sha256 == ACT && self.campaign_sha256 == CAMPAIGN
            && self.closed_head == proof.cut().head && self.forensic_receipt_sha256 == crate::reserved_paid::digest(proof)?
            && self.owner_grant_sha256 != OWNER && self.start_unix_seconds != 0
            && self.end_unix_seconds.checked_sub(self.start_unix_seconds).is_some_and(|n|(1..=7200).contains(&n)),
            "different four-role operating marker")?;
        Ok(proof)
    }
    fn control_version(&self) -> u64 {
        self.remaining.as_ref().map_or(283,|p|p.closed_control_version.saturating_add(1))
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CarriedParent {
    pub opening: Box<Opening>,
    pub claim: ReceiptAnchor,
}

impl Opening {
    pub fn prior_four_role_opening(&self) -> Option<&Opening> {
        self.remaining.as_ref()?.carried_parent.as_ref().map(|c| c.opening.as_ref())
    }

    fn check_parent_resume(&self, source: &RemainingSource, carry: &CarriedParent) -> Result<(), LabError> {
        let prior = &carry.opening;
        require(prior.schema == "olmo-after-inspector/1" && prior.prior_four_role_opening().is_none(),
                "a claim carry requires an original four-role epoch")?;
        let before = prior.validate_remaining()?;
        let ids = Ids::new(Role::Parent)?;
        for pin in [&carry.claim.head, &carry.claim.request_hash] { crate::validate_digest(pin)?; }
        require(self.schema == "olmo-after-claimed-parent/1"
            && source.predecessor_epoch_sha256 == prior.id()?
            && source.closed_control_version == before.closed_control_version.checked_add(2).ok_or_else(||crate::conflict("control overflow"))?
            && source.inspector == before.inspector && source.result_sha256 == before.result_sha256
            && source.inspector.sequence < carry.claim.sequence
            && carry.claim.sequence.checked_add(1) == Some(source.closed.sequence)
            && carry.claim.command_id == format!("{}-claim",ids.attempt)
            && carry.claim.head != source.closed.head
            && self.role_window_sha256 != prior.role_window_sha256
            && self.owner_grant_sha256 != prior.owner_grant_sha256
            && self.closed_head == source.closed.head,
            "parent claim or prior four-role epoch differs")
    }
}
