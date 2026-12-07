//! Explicit offline collection under an administrator-selected decision hash.
//! Reuses the daemon's writer fence. Does not settle, issue a permit or send.
use lab_core::LabError;
use lab_store::{
    local::{LocalCollectionAdmission, SupervisedNoStart},
    tiny_recovery::TinyRecoveryAdmission,
    Store,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, path::Path};

const PREVIEW: &str = "inspect-supervised-tiny-no-start-v1";
const COLLECT: &str = "collect-supervised-tiny-no-start-v1";
pub fn is_mode(mode: &str) -> bool {
    matches!(mode, PREVIEW | COLLECT)
}
fn conflict(msg: &str) -> LabError {
    LabError::Conflict(msg.into())
}
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str, LabError> {
    value[key]
        .as_str()
        .ok_or_else(|| conflict("required decision field unavailable"))
}
fn document(path: &Path, hash: &str) -> Result<Value, LabError> {
    lab_core::validate_digest(hash)?;
    let raw = crate::worker_tls::private_read(path, 65536, true)?;
    if sagrada_lab::sha256(&raw) != hash {
        return Err(conflict("selected evidence hash differs"));
    }
    lab_core::decode_record_json(&raw)
}

fn evidence(path: &Path, digest: &str) -> Result<Value, LabError> {
    let d = document(path, digest)?;
    if d["schema_version"] != 1
        || d["profile"] != "supervised_tiny_no_numerical_start_decision_v1"
        || d["decision_maker"] != "lab-director"
        || d["decision"] != "numerical_start_excluded"
        || d["scientific_result"] != "none"
        || d["worker_terminal_receipt"] != "unavailable"
        || d["financial_settlement"] != "separate_authority_operation"
    {
        return Err(conflict(
            "decision does not authorize supervised no-start collection",
        ));
    }
    let dir = path
        .parent()
        .ok_or_else(|| conflict("missing private decision directory"))?;
    let manifest = document(
        &dir.join("assessment.json"),
        text(&d, "evidence_manifest_sha256")?,
    )?;
    let assessment = &manifest["assessment"];
    if assessment["assessment"] != "consistent_with_precontainer_refusal"
        || assessment["terminal_outcome_established"] != false
        || assessment["canonical_writes"] != 0
        || assessment["attempt"] != d["attempt_id"]
        || assessment["authority_head"] != d["observed_authority_head"]
        || assessment["observations_sha256"] != d["observations_sha256"]
    {
        return Err(conflict("selected decision and assessment disagree"));
    }
    let roles = &d["observations_sha256"];
    if roles.as_object().map(|m| m.len()) != Some(5) {
        return Err(conflict("invalid evidence inventory"));
    }
    for role in [
        "authority_inventory",
        "sender",
        "worker",
        "release",
        "engine",
    ] {
        let observed = document(&dir.join(format!("{role}.json")), text(roles, role)?)?;
        if role == "sender"
            && (observed["generation"] != d["authority_generation"]
                || observed["start_sequence"] != d["consumption_sequence"]
                || observed["start_command"] != d["consumption_command_id"]
                || observed["start_request_hash"] != d["consumption_request_sha256"]
                || observed["attempt"] != d["attempt_id"]
                || observed["authority_head"] != d["observed_authority_head"])
        {
            return Err(conflict("original sender identity differs from decision"));
        }
    }
    Ok(d)
}

pub fn run(mode: &str, fields: &BTreeMap<String, String>) -> Result<Value, LabError> {
    if !is_mode(mode)
        || ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"]
            .iter()
            .any(|k| std::env::var_os(k).is_some())
    {
        return Err(conflict("explicit offline adjudication required"));
    }
    crate::archive_maintenance::validate_selection(mode, fields)?;
    let digest = &fields["--plan-sha256"];
    let d = evidence(Path::new(&fields["--plan-file"]), digest)?;
    let generation = text(&d, "authority_generation")?;
    if generation != fields["--generation"]
        || d["observed_authority_head"] != fields["--expected-head"]
    {
        return Err(conflict(
            "selected decision belongs to another authority snapshot",
        ));
    }
    let mut store = Store::open(Path::new(&fields["--db"]), generation)?;
    if store.database_capacity_status()?.is_none() {
        return Err(conflict("hosted database capacity guard is absent"));
    }
    store.canonical_storage_status()?;
    let current = store.info()?;
    if current.head != fields["--expected-head"]
        || current.sequence.to_string() != fields["--expected-sequence"]
        || !store
            .entity("lab:control")?
            .is_some_and(|e| e.data["paused"] == true)
    {
        return Err(conflict("paused authority snapshot required"));
    }
    let admission = store.tiny_recovery_by_start(
        text(&d, "consumption_command_id")?,
        d["consumption_sequence"]
            .as_u64()
            .ok_or_else(|| conflict("missing start sequence"))?,
        text(&d, "consumption_request_sha256")?,
    )?;
    let TinyRecoveryAdmission::Pending(snapshot) = admission else {
        return Err(conflict(
            "original attempt already has a collection; inspect its receipt",
        ));
    };
    let (command, completion) = snapshot.verify()?.verify_supervised_no_start(|inv| {
        if d["attempt_id"] != inv.ticket.attempt_id || generation != inv.ticket.authority_generation
        {
            return Err(conflict("consumed invocation differs from decision"));
        }
        Ok(SupervisedNoStart {
            authority_generation: generation.into(),
            attempt_id: inv.ticket.attempt_id.clone(),
            consumption_request_sha256: text(&d, "consumption_request_sha256")?.into(),
            decision_sha256: digest.clone(),
            evidence_manifest_sha256: text(&d, "evidence_manifest_sha256")?.into(),
            verifier_release_sha256: sagrada_lab::sha256(include_bytes!("tiny_adjudication.rs")),
        })
    })?;
    let LocalCollectionAdmission::Pending(publication) =
        store.local_collection_admission(&command, completion)?
    else {
        return Err(conflict("concurrent collection already retained"));
    };
    if mode == PREVIEW {
        return Ok(
            json!({"eligible":true,"collection":command.command_id,"head":current.head,"committed":false}),
        );
    }
    let receipt = store.execute_execution(publication.publish()?)?;
    Ok(json!({"committed":true,"receipt":receipt,"settled_by_this_operation":false}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::PermissionsExt};

    fn put(dir: &Path, name: &str, value: &Value) -> String {
        let raw = serde_json::to_vec(value).unwrap();
        let path = dir.join(name);
        fs::write(&path, &raw).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        sagrada_lab::sha256(&raw)
    }

    #[test]
    fn selected_decision_requires_all_originals_and_the_same_consumed_start() {
        let temp = tempfile::tempdir().unwrap();
        let dir = temp.path().canonicalize().unwrap();
        let mut roles = serde_json::Map::new();
        for role in ["authority_inventory", "worker", "release", "engine"] {
            roles.insert(
                role.into(),
                json!(put(
                    &dir,
                    &format!("{role}.json"),
                    &json!({"fixture": role})
                )),
            );
        }
        let sender = json!({"generation":"g", "start_sequence":3, "start_command":"consume",
            "start_request_hash":"a".repeat(64), "attempt":"a", "authority_head":"b".repeat(64)});
        roles.insert("sender".into(), json!(put(&dir, "sender.json", &sender)));
        let manifest = json!({"assessment":{"assessment":"consistent_with_precontainer_refusal",
            "terminal_outcome_established":false,"canonical_writes":0,"observations_sha256":roles,
            "attempt":"a","authority_head":"b".repeat(64)}});
        let mut d = json!({"schema_version":1,"profile":"supervised_tiny_no_numerical_start_decision_v1",
            "decision_maker":"lab-director","decision":"numerical_start_excluded",
            "scientific_result":"none","worker_terminal_receipt":"unavailable",
            "financial_settlement":"separate_authority_operation","attempt_id":"a",
            "authority_generation":"g","consumption_command_id":"consume",
            "consumption_request_sha256":"a".repeat(64),"consumption_sequence":3,
            "observed_authority_head":"b".repeat(64),"observations_sha256":roles,
            "evidence_manifest_sha256":put(&dir,"assessment.json",&manifest)});
        let path = dir.join("decision.json");
        let good = put(&dir, "decision.json", &d);
        assert!(evidence(&path, &good).is_ok());
        d["consumption_sequence"] = json!(4);
        let changed = put(&dir, "decision.json", &d);
        assert!(evidence(&path, &changed).is_err());
        assert!(evidence(&path, &good).is_err());
        d["consumption_sequence"] = json!(3);
        assert_eq!(put(&dir, "decision.json", &d), good);
        fs::remove_file(dir.join("engine.json")).unwrap();
        assert!(evidence(&path, &good).is_err());
    }
}
