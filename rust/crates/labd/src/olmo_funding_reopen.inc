// Included in the private campaign startup module of the successor build.
// A later funding observation can advance the ledger without replacing the CPU receipt.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FundingReopen {
    schema: String,
    original_status_sha256: String,
    archive_forward_sha256: String,
    stopped_backup_sha256: String,
    database: serde_json::Value,
    journals: serde_json::Value,
    cpu_receipts: BTreeMap<String, serde_json::Value>,
    funding_receipt: Option<serde_json::Value>,
    funding: Pin,
    closed_window: Option<serde_json::Value>,
}

const FUNDING_CPU_HEAD: &str = "5aa4cc111e2fd5e09294bec719a1ebb24ab6a6fdf47a9c752c5e8b3eb9f273d2";
const FUNDING_CPU_RECEIPTS: &str = "d048157f91c4648eaef6c1b69d8e85292b46cc6dbdbb626b5cf4e35e3087c757";
const FUNDING_ORIGINAL_STATUS: &str = "5b8538074f63da11b07c941ccfc7d02a209a34b630a653c4505f848dc91ad752";
const FUNDING_ARCHIVE_FORWARD: &str = "16cdc0ee7dbc324d20989377859ecc07e77e8946530104f3009a3567d26d0bbd";
const CLOSED_TIP: &str = "340f13e79ce35b696da594ccb6ed9d7980ed52aa8a9196ec6d47b3f6c1792d76";
const CLOSED_SQLITE: &str = "d0fe0255a13c5ab0ee122818968cc7e2e1c6944197d0fd338fa1c609a15954d8";
const CLOSED_JOURNALS: &str = "4568006d1e35994f49f7ca0d26e39319dce3e1406c4fce2d920a12844c1a3f5a";
const CLOSED_BACKUP: &str = "bf50b9e08e4ea564d5c2d2fb351a77ebe0902e96833d4d5366028c1862fd7893";
const CLOSED_WITNESS: &str = "43b81fcf836bea07a79709ec435092a38dc87ec824e745f099951b18a4708271";
const ORIGINAL_TRANCHE_RECEIPT: &str = "25eed472f4c9b56ca9095ac3e9a50e74ac63efa8f97e28b31b99f14dcc50e1c6";

fn record_pin(v: &serde_json::Value) -> Result<String,LabError> {
    Ok(sagrada_lab::sha256(&lab_core::canonical_record_bytes(v)?))
}

impl FundingReopen {
    fn apply(&self, original: &mut serde_json::Value, archive_pin: &str) -> Result<(), LabError> {
        let cpu = serde_json::to_value(&self.cpu_receipts).map_err(|_| invalid())?;
        let tip = &self.database["tip"];
        let closed = self.closed_window.is_some();
        if self.schema != (if closed { "olmo-funding-stopped-cut/2" } else { "olmo-funding-stopped-cut/1" })
            || self.original_status_sha256 != FUNDING_ORIGINAL_STATUS
            || self.archive_forward_sha256 != FUNDING_ARCHIVE_FORWARD
            || archive_pin != FUNDING_ARCHIVE_FORWARD
            || sagrada_lab::sha256(&lab_core::canonical_record_bytes(&cpu)?) != FUNDING_CPU_RECEIPTS
            || tip["generation"] != "rust-paused-authority-2881"
            || tip["schema_version"] != 22
            || original["checkpoint"]["journals"]["canonical_plan_sha256"]
                != self.journals["canonical_plan_sha256"]
        {
            return Err(invalid());
        }
        lab_core::validate_digest(&self.funding.sha256)?;
        lab_core::validate_digest(&self.stopped_backup_sha256)?;
        // The authenticated enrollment checks the funding command, decision, old and new
        // budgets and the original CPU-to-funding event link in the opened store.
        match (tip["sequence"].as_u64(), self.funding_receipt.as_ref(), self.closed_window.as_ref()) {
            (Some(1483), None, None) if tip["head"] == FUNDING_CPU_HEAD => {}
            (Some(1484), Some(receipt), None) if receipt["sequence"] == 1484
                && receipt["head"].is_string() && receipt["head"] == tip["head"]
                && receipt["outcome"]["budget_id"] == "legacy"
                && receipt["outcome"]["dispatch_authorized"] == false => {}
            (Some(1487), Some(receipt), Some(window)) if tip["head"] == CLOSED_TIP
                && self.stopped_backup_sha256 == CLOSED_BACKUP && self.database["database_sha256"] == CLOSED_SQLITE
                && record_pin(&self.journals)? == CLOSED_JOURNALS && record_pin(receipt)? == ORIGINAL_TRANCHE_RECEIPT
                && record_pin(window)? == CLOSED_WITNESS => {}
            (Some(1490), Some(receipt), Some(window)) if tip["head"] == lab_core::olmo_recovery::parent_replication::CLOSED_HEAD
                && self.stopped_backup_sha256 == "dd37e631a29e1ef6e02ca7981f28ce8ac2fc57756cbdab6a73d8b170b9314b6d" && self.database["database_sha256"] == "b19a2f8fb9155d05ec5da47e5a18448e707c55978b1fb51208d9adb1214208c9"
                && record_pin(&self.journals)? == CLOSED_JOURNALS && record_pin(receipt)? == ORIGINAL_TRANCHE_RECEIPT
                && record_pin(window)? == "693fc6271016c34090deaccdf87bdd432350c78f01c9bb38628a8e43bfda818d" => {}
            _ => return Err(invalid()),
        }
        // Deserialize using the store's own strict types before changing the selection.
        let mut checkpoint = original["checkpoint"].clone();
        checkpoint["database"] = self.database.clone();
        checkpoint["journals"] = self.journals.clone();
        let _: GpuDiskCheckpoint = serde_json::from_value(checkpoint.clone()).map_err(|_| invalid())?;
        original["checkpoint"] = checkpoint;
        let receipts = original["receipts"].as_object_mut().ok_or_else(invalid)?;
        for (id, receipt) in &self.cpu_receipts {
            if receipts.insert(id.clone(), receipt.clone()).is_some() {
                return Err(invalid());
            }
        }
        if let Some(receipt) = &self.funding_receipt {
            if receipts.insert("funding_release".into(), receipt.clone()).is_some() {
                return Err(invalid());
            }
        }
        if let Some(closed) = &self.closed_window {
            // The digest binds the physical source/close observation and the exact three original
            // receipts in sequence. path_private also reads each receipt from the opened store.
            let rows = closed["receipts"].as_array().ok_or_else(invalid)?;
            for row in rows {
                let id = row["command_id"].as_str().ok_or_else(invalid)?;
                if receipts.insert(id.to_owned(), row.clone()).is_some() {
                    return Err(invalid());
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod closed_tip_reopen {
    use super::*;
    use serde_json::{json,Value};
    const CUT: &[u8] = include_bytes!("olmo_closed_window_reopen_test.json");

    fn initial() -> Value {
        json!({"checkpoint":{"journals":{"canonical_plan_sha256":
            "32760eeb31861f0775506e9f6cc86bd5548c0f1deaa94363daa9157c3675d40f"}},"receipts":{}})
    }

    #[test]
    fn measured_1487_cut_preserves_funding_and_each_original_window_receipt() {
        let v:FundingReopen=canonical(CUT).unwrap();
        let mut basis=initial();
        v.apply(&mut basis,FUNDING_ARCHIVE_FORWARD).unwrap();
        assert_eq!(basis["checkpoint"]["database"]["tip"]["sequence"],1487);
        let rows=basis["receipts"].as_object().unwrap();
        assert_eq!(rows.len(),v.cpu_receipts.len()+4);
        for row in v.closed_window.as_ref().unwrap()["receipts"].as_array().unwrap(){
            assert_eq!(rows.get(row["command_id"].as_str().unwrap()),Some(row));
        }
        assert_eq!(rows.get("funding_release"),v.funding_receipt.as_ref());
    }

    #[test]
    fn closed_1490_start_checks_the_scope_submit_and_six_receipts() {
        let original=include_bytes!("olmo_parent_scope_closed_reopen.json");
        let selected:FundingReopen=canonical(original).unwrap();
        let mut cut=initial();
        selected.apply(&mut cut,FUNDING_ARCHIVE_FORWARD).unwrap();
        assert_eq!(cut["checkpoint"]["database"]["tip"]["sequence"],1490);
        assert_eq!(cut["receipts"].as_object().unwrap().len(),selected.cpu_receipts.len()+7);
        for path in ["/closed_window/receipts/4/head","/closed_window/uncommitted_submit_sha256",
                     "/database/database_sha256","/journals/provider_journal_sha256","/stopped_backup_sha256"] {
            let mut changed:Value=canonical(original).unwrap();
            *changed.pointer_mut(path).unwrap()=json!("7".repeat(64));
            let candidate:FundingReopen=serde_json::from_value(changed).unwrap();
            assert!(candidate.apply(&mut initial(),FUNDING_ARCHIVE_FORWARD).is_err(),"{path}");
        }
    }

    #[test]
    fn swapped_grant_hold_witness_or_database_is_refused() {
        for path in ["/closed_window/receipts/1/request_hash","/closed_window/source_sha256",
                     "/closed_window/private_closure_sha256","/funding_receipt/head",
                     "/database/database_sha256","/journals/archive_journal_sha256","/stopped_backup_sha256"] {
            let mut v:Value=canonical(CUT).unwrap();
            *v.pointer_mut(path).unwrap()=json!("a".repeat(64));
            let candidate:FundingReopen=serde_json::from_value(v).unwrap();
            assert!(candidate.apply(&mut initial(),FUNDING_ARCHIVE_FORWARD).is_err(),"{path}");
        }
        let mut v:Value=canonical(CUT).unwrap();
        v["schema"]=json!("olmo-funding-stopped-cut/1");
        let candidate:FundingReopen=serde_json::from_value(v).unwrap();
        assert!(candidate.apply(&mut initial(),FUNDING_ARCHIVE_FORWARD).is_err());
    }
}
