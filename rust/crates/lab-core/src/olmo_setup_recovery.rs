//! One replacement seed on the three already-held volumes. Original v1
//! receipts, budget obligations and the failed observation stay in the log.
use super::*;
pub const CONSUME: &str = "olmo_setup.recover_seed";
pub const OBSERVE: &str = "olmo_setup.observe_seed_recovery";
pub const NOTE: &str = "olmo_setup.note_seed_recovery";
pub const PRIOR_ID: &str = "olmo-setup-seed_assets-original";
pub const CONSUME_ID: &str = "olmo-setup-seed-recovery-01";
pub const OBSERVE_ID: &str = "olmo-setup-seed-recovery-observed-01";
pub const NOTE_ID: &str = "olmo-setup-seed-recovery-uncertain-01";
pub const CLOSED: &str = "13c76e4880fd201bccd9a490cdb9ebf4a7b7748b5b9d4e9dec3feb154f7f05c3";
const BASE: &str = "637082bf2f404ba29a01dddfcfd2a7e3abf2f4cd41c8657208a16f1c0db75a48";
pub const LIST: &str = "c5b628f7459b707794f84b328de600fa0a32d3e14ceef59b39a2de020f6d816b";
pub const ORIGINAL_SELECTION: &str =
    "494742c60d2a3eb3add69ddf0ae34c3aaab2a14d38dafef8be3b70551ec3c4f8";
const CATALOG: &str = "b30b456baa3bbcd4731e724ecb14a22a54e83588fac2961536cbdfd8630aadb8";
const DISCOVERY: &str = "d08203e898492d25f70a415d4c3bede816cdf010e79500abeaeafe629bae1bbd";
// Hash of the separately transported SDK sender. The supervisor verifies its file before consume.
pub const SENDER: &str = "05cce74b0db62903e0c5f036b8c138ccdaba61a8ab34c825027051ad900ca1b5";
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Recovery {
    pub consumption_command_id: String,
    pub selection_sha256: String,
    pub empty_listing_sha256: String,
    pub operator_result_sha256: Option<String>,
    pub unresolved_note: Option<UnresolvedReason>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConsumeRecovery {
    selection_sha256: String,
    empty_listing: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObserveRecovery {
    consumption_command_id: String,
    original: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NoteRecovery {
    consumption_command_id: String,
    reason: UnresolvedReason,
}
pub fn is_command(kind: &str) -> bool {
    matches!(kind, CONSUME | OBSERVE | NOTE)
}
fn must(v: bool) -> Result<(), LabError> {
    if v {
        Ok(())
    } else {
        Err(conflict(
            "seed recovery differs from the one approved upload on the held volume",
        ))
    }
}
pub(super) fn validate(c: &Envelope) -> Result<(), LabError> {
    match (c.command_type.as_str(), c.command_id.as_str()) {
        (CONSUME, CONSUME_ID) => {
            let q: ConsumeRecovery = payload(&c.payload)?;
            validate_digest(&q.selection_sha256)?;
            must(
                c.expected_head.as_deref() == Some(CLOSED)
                    && reserved_paid::digest(&q.empty_listing)? == LIST
                    && q.empty_listing["stream_complete"] == true
                    && q.empty_listing["entries"] == json!([])
                    && q.empty_listing["consume_id"] == PRIOR_ID
                    && q.empty_listing["workspace_id_sha256"] == effect::WORKSPACE_SHA
                    && q.empty_listing["volume_id"] == "vo-rUknypf0Im1OWVqfFfZY5w",
            )?;
        }
        (OBSERVE, OBSERVE_ID) => {
            must(payload::<ObserveRecovery>(&c.payload)?.consumption_command_id == CONSUME_ID)?
        }
        (NOTE, NOTE_ID) => {
            must(payload::<NoteRecovery>(&c.payload)?.consumption_command_id == CONSUME_ID)?
        }
        _ => return Err(invalid("unsupported seed recovery command or identifier")),
    }
    Ok(())
}
pub fn selection(data: &Data) -> Result<Value, LabError> {
    selection_for_profile(data, crate::operator_identity::FIXTURE_PROFILE)
}
pub fn selection_for_profile(data: &Data, profile: &str) -> Result<Value, LabError> {
    let mut original = data.clone();
    original.seed_recovery = None;
    must(reserved_paid::digest(&original)? == BASE)?;
    let selected = original.selection_for_profile(Step::SeedAssets, profile)?;
    let orig_sel_sha = reserved_paid::digest(&selected)?;
    if crate::operator_identity::sha256_str(profile) == crate::operator_identity::HISTORICAL_PROFILE_SHA256 {
        must(orig_sel_sha == ORIGINAL_SELECTION)?;
    } else {
        must(profile == crate::operator_identity::FIXTURE_PROFILE)?;
    }
    Ok(
        json!({"schema":"olmo-seed-recovery-selection/1","original":selected,
        "original_consumption_command_id":PRIOR_ID,"original_selection_sha256":orig_sel_sha,
        "empty_listing_sha256":LIST,"sender_sha256":SENDER}),
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultOriginal {
    schema: String,
    selection_sha256: String,
    original: Value,
    transfer: Transfer,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Transfer {
    catalog_sha256: String,
    discovery_request_sha256: String,
    discovery_response_sha256: String,
    requested_blocks: Vec<(usize, u64)>,
    requested_block_count: u64,
    requested_bytes: u64,
    successful_put_count: u64,
    successful_put_bytes: u64,
    put_receipts_sha256: String,
}
fn checked_transfer(t: &Transfer, commit: &Value) -> Result<(), LabError> {
    must(t.catalog_sha256 == CATALOG && t.discovery_request_sha256 == DISCOVERY)?;
    for value in [&t.discovery_response_sha256, &t.put_receipts_sha256] {
        validate_digest(value)?;
    }
    const BLOCK: u64 = 8 << 20;
    let mut total = 0;
    for (i, &(file, block)) in t.requested_blocks.iter().enumerate() {
        let (_, size) = effect::FILES
            .get(file)
            .ok_or_else(|| invalid("seed block file index exceeds inventory"))?;
        must(
            block < size.div_ceil(BLOCK) && (i == 0 || t.requested_blocks[i - 1] < (file, block)),
        )?;
        total += (size - block * BLOCK).min(BLOCK);
    }
    let n = t.requested_blocks.len() as u64;
    must(
        n <= 715
            && t.requested_block_count == n
            && t.successful_put_count == n
            && t.requested_bytes == total
            && t.successful_put_bytes == total,
    )?;
    if n == 0 {
        must(
            commit["put_files_rpc_count"] == 1
                && commit["request_sha256"] == t.discovery_request_sha256
                && commit["response_sha256"] == t.discovery_response_sha256
                && reserved_paid::digest(&json!([]))? == t.put_receipts_sha256,
        )?;
    } else {
        must(
            commit["put_files_rpc_count"] == 2
                && reserved_paid::digest(&json!([]))? != t.put_receipts_sha256
                && commit["response_sha256"] != t.discovery_response_sha256,
        )?;
    }
    Ok(())
}
pub(super) fn transition(
    c: &Envelope,
    r: &impl StateReader,
    entity: Entity,
    mut data: Data,
) -> Result<Transition, LabError> {
    for key in ["lab:control", "budget:legacy"] {
        require_precondition(c, key)?;
    }
    must(required(r, "lab:control")?.data == json!({"paused":true}))?;
    let select_sha = reserved_paid::digest(&selection_for_profile(&data, r.operator_profile())?)?;
    let outcome = match c.command_type.as_str() {
        CONSUME => {
            let q: ConsumeRecovery = payload(&c.payload)?;
            must(
                entity.version == 9
                    && data.seed_recovery.is_none()
                    && q.selection_sha256 == select_sha,
            )?;
            let (_, b) = execution::budget(r, "legacy")?;
            must(data.allocation.budget_approval_sha256 == b.approval_sha256)?;
            account(accounting::indexed_budget_totals(&b.authority, &b.totals))?
                .check_existing_claim()
                .map_err(|_| conflict("held setup budget unavailable"))?;
            data.seed_recovery = Some(Recovery {
                consumption_command_id: CONSUME_ID.into(),
                selection_sha256: select_sha.clone(),
                empty_listing_sha256: LIST.into(),
                operator_result_sha256: None,
                unresolved_note: None,
            });
            json!({"step":"seed_assets","selection_sha256":select_sha,"outcome":"unresolved","new_reservation_nano_usd":0,"dispatch_authorized":false})
        }
        OBSERVE => {
            let q: ObserveRecovery = payload(&c.payload)?;
            let proof: ResultOriginal = payload(&q.original)?;
            must(
                proof.schema == "olmo-seed-recovery-result/1"
                    && proof.selection_sha256 == select_sha,
            )?;
            effect::verify_result(Step::SeedAssets, &data.context(), &proof.original)?;
            checked_transfer(&proof.transfer, &proof.original["evidence"]["commit"])?;
            let rec = data
                .seed_recovery
                .as_mut()
                .ok_or_else(|| conflict("seed recovery was never consumed"))?;
            must(
                rec.consumption_command_id == q.consumption_command_id
                    && rec.operator_result_sha256.is_none()
                    && rec.selection_sha256 == select_sha,
            )?;
            rec.operator_result_sha256 = Some(reserved_paid::digest(&q.original)?);
            json!({"step":"seed_assets","recovery":true,"operator_result_sha256":rec.operator_result_sha256,
                "requested_blocks":proof.transfer.requested_block_count,"uploaded_bytes":proof.transfer.successful_put_bytes,
                "mounted_sha256_verified":false,"provider_custody_verified":false,"holds_released":false,"dispatch_authorized":false})
        }
        NOTE => {
            let q: NoteRecovery = payload(&c.payload)?;
            let rec = data
                .seed_recovery
                .as_mut()
                .ok_or_else(|| conflict("seed recovery was never consumed"))?;
            must(
                rec.consumption_command_id == q.consumption_command_id
                    && rec.operator_result_sha256.is_none()
                    && rec.unresolved_note.is_none(),
            )?;
            rec.unresolved_note = Some(q.reason);
            json!({"step":"seed_assets","recovery":true,"outcome":"unresolved","holds_released":false,"dispatch_authorized":false})
        }
        _ => return Err(invalid("unknown seed recovery")),
    };
    Ok(Transition {
        writes: vec![changed(entity, to_value(data)?)?],
        outcome,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn originals() -> (Entity, Value) {
        let row: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo-seed-recovery-original-1394.json"
        ))
        .unwrap();
        (
            serde_json::from_value(row["setup"].clone()).unwrap(),
            row["listing"].clone(),
        )
    }

    struct Rows(BTreeMap<String, Entity>);
    impl StateReader for Rows {
        fn entity(&self, key: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(key).cloned())
        }
    }

    fn rows() -> Rows {
        let (setup, _) = originals();
        let data: Data = parse_stored(&setup.data).unwrap();
        let totals = data.add_contributions(IndexedBudget::empty()).unwrap();
        let mut control = created("lab", "control", json!({"paused":true}));
        control.version = 272;
        let mut budget = created(
            "budget",
            "legacy",
            json!({"budget_id":"legacy",
            "approval_sha256":data.allocation.budget_approval_sha256,
            "authority":{"ceiling_nano_usd":30000000000i64,"released_nano_usd":30000000000i64},
            "totals":totals}),
        );
        budget.version = 147;
        Rows(
            [setup, control, budget]
                .into_iter()
                .map(|e| (e.key.clone(), e))
                .collect(),
        )
    }

    fn command(rows: &Rows, kind: &str, id: &str, body: Value) -> Envelope {
        Envelope {
            schema_version: 1,
            command_type: kind.into(),
            command_id: id.into(),
            expected_head: Some(CLOSED.into()),
            payload: body,
            preconditions: rows
                .0
                .iter()
                .map(|(key, e)| (key.clone(), e.version))
                .collect(),
        }
    }

    #[test]
    fn only_original_paused_empty_volume_gets_one_separate_upload() {
        let mut rows = rows();
        let (original, listing) = originals();
        let data: Data = parse_stored(&original.data).unwrap();
        assert_eq!(to_value(&data).unwrap(), original.data);
        let sha = reserved_paid::digest(&selection(&data).unwrap()).unwrap();
        let c = command(
            &rows,
            CONSUME,
            CONSUME_ID,
            json!({"selection_sha256":sha,"empty_listing":listing}),
        );
        let t = super::super::decide(&c, &rows).unwrap();
        assert_eq!(t.writes.len(), 1);
        assert_eq!(t.outcome["new_reservation_nano_usd"], 0);
        let mut restored = t.writes[0].data.clone();
        restored.as_object_mut().unwrap().remove("seed_recovery");
        assert_eq!(restored, original.data);
        let mut bad = c.clone();
        bad.payload["empty_listing"]["entries"] = json!(["config.json"]);
        assert!(super::super::decide(&bad, &rows).is_err());
        bad = c.clone();
        bad.expected_head = None;
        assert!(super::super::decide(&bad, &rows).is_err());
        bad = c.clone();
        bad.preconditions.remove("budget:legacy");
        assert!(super::super::decide(&bad, &rows).is_err());
        bad = c.clone();
        bad.payload["selection_sha256"] = json!(LIST);
        assert!(super::super::decide(&bad, &rows).is_err());
        rows.0.insert(KEY.into(), t.writes[0].clone());
        assert!(super::super::decide(&c, &rows).is_err());
        let mut again = c.clone();
        again.preconditions.insert(KEY.into(), 10);
        assert!(super::super::decide(&again, &rows).is_err());
        let note = command(
            &rows,
            NOTE,
            NOTE_ID,
            json!({"consumption_command_id":CONSUME_ID,"reason":"incomplete_observation"}),
        );
        let t = super::super::decide(&note, &rows).unwrap();
        let pending: Data = parse_stored(&t.writes[0].data).unwrap();
        assert!(!pending.observed(&pending.actions[3]));
        assert!(pending.actions[3].unresolved_note.is_some());
        assert!(pending
            .seed_recovery
            .unwrap()
            .operator_result_sha256
            .is_none());
    }

    #[test]
    fn separate_sdk_return_unlocks_only_the_following_cpu_stage() {
        let mut rows = rows();
        let (old, listing) = originals();
        let data: Data = parse_stored(&old.data).unwrap();
        let selected = reserved_paid::digest(&selection(&data).unwrap()).unwrap();
        let sample: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo-seed-recovery-generated-partial.json"
        ))
        .unwrap();
        let consume = command(
            &rows,
            CONSUME,
            CONSUME_ID,
            json!({"selection_sha256":selected,"empty_listing":listing}),
        );
        let t = super::super::decide(&consume, &rows).unwrap();
        rows.0.insert(KEY.into(), t.writes[0].clone());
        let observed = command(
            &rows,
            OBSERVE,
            OBSERVE_ID,
            json!({"consumption_command_id":CONSUME_ID,"original":sample}),
        );
        let mut wrong = observed.clone();
        wrong.payload["original"]["transfer"]["successful_put_count"] = json!(0);
        assert!(super::super::decide(&wrong, &rows).is_err());
        let t = super::super::decide(&observed, &rows).unwrap();
        assert_eq!(t.writes.len(), 1);
        assert_eq!(t.outcome["requested_blocks"], 3);
        assert_eq!(t.outcome["uploaded_bytes"], 16777839);
        let d: Data = parse_stored(&t.writes[0].data).unwrap();
        assert!(d.observed(&d.actions[3]));
        assert_eq!(old.data["actions"], t.writes[0].data["actions"]);
        assert_eq!(old.data["storage"], t.writes[0].data["storage"]);
        assert_eq!(old.data["prepare"], t.writes[0].data["prepare"]);
        assert!(d.actions[3].operator_result_sha256.is_none());
        rows.0.insert(KEY.into(), t.writes[0].clone());
        assert!(super::super::decide(&observed, &rows).is_err());
    }

    #[test]
    fn counts_every_returned_put_and_allows_provider_cache() {
        let e = reserved_paid::digest(&json!([])).unwrap();
        let mut t = Transfer {
            catalog_sha256: CATALOG.into(),
            discovery_request_sha256: DISCOVERY.into(),
            discovery_response_sha256: LIST.into(),
            requested_blocks: vec![],
            requested_block_count: 0,
            requested_bytes: 0,
            successful_put_count: 0,
            successful_put_bytes: 0,
            put_receipts_sha256: e,
        };
        let cached =
            json!({"put_files_rpc_count":1,"request_sha256":DISCOVERY,"response_sha256":LIST});
        assert!(checked_transfer(&t, &cached).is_ok());
        t.requested_blocks = vec![(0, 0), (1, 0)];
        t.put_receipts_sha256 = BASE.into();
        t.requested_block_count = 2;
        t.successful_put_count = 2;
        t.requested_bytes = 623 + 7137177;
        t.successful_put_bytes = t.requested_bytes;
        let committed =
            json!({"put_files_rpc_count":2,"request_sha256":DISCOVERY,"response_sha256":BASE});
        assert!(checked_transfer(&t, &committed).is_ok());
        t.successful_put_bytes -= 1;
        assert!(checked_transfer(&t, &committed).is_err());
        t.successful_put_bytes += 1;
        t.requested_blocks[1] = (0, 0);
        assert!(checked_transfer(&t, &committed).is_err());
        t.requested_blocks[1] = (1, 0);
        t.catalog_sha256 = LIST.into();
        assert!(checked_transfer(&t, &committed).is_err());
    }
}
