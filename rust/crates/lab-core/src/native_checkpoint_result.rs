//! Verify content-only native checkpoint results against pinned inputs.

use crate::{
    canonical_record_bytes, decode_record_json, remote::ObjectRef, validate_digest, LabError,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ARMS: [&str; 3] = ["native_candidate", "native_default", "complete_evidence"];

fn invalid() -> LabError {
    LabError::Invalid("Native checkpoint content result differs from authorized inputs".into())
}

fn reference(raw: &[u8]) -> ObjectRef {
    ObjectRef {
        sha256: format!("{:x}", Sha256::digest(raw)),
        size_bytes: raw.len() as u64,
    }
}

/// Checks the exact result bytes that the installed collector verified and
/// supplies to Rust. The caller owns authentication and transport provenance.
/// The returned object is content evidence, with no load or capability claim.
pub fn verify(
    spec_raw: &[u8],
    expected_spec_sha256: &str,
    expected_bootstrap_sha256: &str,
    result_raw: &[u8],
) -> Result<ObjectRef, LabError> {
    validate_digest(expected_bootstrap_sha256)?;
    if spec_raw.len() > 65_536
        || reference(spec_raw).sha256 != expected_spec_sha256
        || result_raw.is_empty()
        || result_raw.len() > 8_192
    {
        return Err(invalid());
    }
    // The admitted Python specification has its own pinned byte identity and
    // includes floating-point model parameters. Keep its codec separate.
    let spec: Value = serde_json::from_slice(spec_raw).map_err(|_| invalid())?;
    let result = decode_record_json(result_raw)?;
    if canonical_record_bytes(&result)? != result_raw
        || spec["schema"] != "native-checkpoint-sandbox-spec/1"
        || spec["grant"]["schema"] != "native-checkpoint-content-read/1"
    {
        return Err(invalid());
    }
    let inventory = spec["inventory_sha256"].as_str().ok_or_else(invalid)?;
    validate_digest(inventory)?;
    let grant = &spec["grant"];
    let volume = grant["volume_id"].as_str().ok_or_else(invalid)?;
    crate::validate_id(volume)?;
    if !volume.starts_with("vo-")
        || volume.len() <= 3
        || grant["inventory_sha256"] != inventory
        || grant["mount_path"] != "/mnt/native-checkpoints"
        || spec["bindings"].as_object().map(|b| b.len()) != Some(ARMS.len())
        || grant["bindings"].as_object().map(|b| b.len()) != Some(ARMS.len())
    {
        return Err(invalid());
    }
    let rows = result["observation"]["observations"]
        .as_array()
        .ok_or_else(invalid)?;
    if rows.len() != ARMS.len() {
        return Err(invalid());
    }
    let mut total = 0_u64;
    let mut verified = Vec::with_capacity(ARMS.len());
    let mut paths = std::collections::BTreeSet::new();
    let volume_prefix = format!("/__modal/volumes/{volume}/");
    for (arm, row) in ARMS.into_iter().zip(rows) {
        let catalog = &spec["bindings"][arm];
        let binding = &catalog["binding"];
        let binding_sha = catalog["binding_sha256"].as_str().ok_or_else(invalid)?;
        validate_digest(binding_sha)?;
        let checkpoint = &binding["checkpoint"];
        let content = checkpoint["sha256"].as_str().ok_or_else(invalid)?;
        validate_digest(content)?;
        let relative_path = checkpoint["path"]
            .as_str()
            .and_then(|p| p.strip_prefix(&volume_prefix))
            .ok_or_else(invalid)?;
        let bytes = checkpoint["bytes"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or_else(invalid)?;
        let elapsed = row["read_and_hash_ns"]
            .as_u64()
            .filter(|n| *n <= 900_000_000_000)
            .ok_or_else(invalid)?;
        if binding["arm"] != arm
            || binding["completed_updates"] != 24
            || grant["bindings"][arm] != binding_sha
            || !relative_path.ends_with(".pt")
            || relative_path
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
            || !paths.insert(relative_path)
        {
            return Err(invalid());
        }
        total = total.checked_add(bytes).ok_or_else(invalid)?;
        verified.push(json!({
            "arm": arm, "binding_sha256": binding_sha, "relative_path": relative_path,
            "verified_bytes": bytes, "content_sha256": content, "content_verified": true,
            "load_verified": false, "read_and_hash_ns": elapsed,
        }));
    }
    let expected: Value = json!({
        "schema": "native-checkpoint-sandbox-result/1", "bootstrap_sha256": expected_bootstrap_sha256,
        "observation": {
            "schema": "alpha-native-checkpoint-content-observation-v1", "inventory_sha256": inventory,
            "grant_sha256": reference(&canonical_record_bytes(grant)?).sha256, "volume_id": volume,
            "mount_path": "/mnt/native-checkpoints", "verified_bytes": total, "content_verified": true,
            "load_verified": false, "observations": verified,
        }
    });
    if result != expected {
        return Err(invalid());
    }
    Ok(reference(result_raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Map;

    #[test]
    fn binds_all_three_rows_and_refuses_load_claims() {
        let pin = "a".repeat(64);
        let mut bindings = Map::new();
        let mut grant_bindings = Map::new();
        let mut rows = Vec::new();
        for (index, arm) in ARMS.into_iter().enumerate() {
            let path = format!("runs/{arm}.pt");
            let hash = format!("{:064x}", index + 1);
            bindings.insert(arm.into(), json!({
                "binding_sha256": hash,
                "binding": {"arm": arm, "completed_updates": 24, "model_recipe": {"scale": 1.0},
                    "checkpoint": {"sha256": pin, "bytes": 9, "path": format!("/__modal/volumes/vo-test/{path}")}}
            }));
            grant_bindings.insert(arm.into(), json!(hash));
            rows.push(json!({"arm": arm, "binding_sha256": hash, "relative_path": path, "verified_bytes": 9,
                "content_sha256": pin, "content_verified": true, "load_verified": false, "read_and_hash_ns": 42}));
        }
        let grant = json!({"schema": "native-checkpoint-content-read/1", "inventory_sha256": pin,
            "volume_id": "vo-test", "mount_path": "/mnt/native-checkpoints", "bindings": grant_bindings});
        let spec = serde_json::to_vec(&json!({"schema": "native-checkpoint-sandbox-spec/1",
            "inventory_sha256": pin, "grant": grant, "bindings": bindings}))
        .unwrap();
        let spec_pin = reference(&spec).sha256;
        let value = json!({"schema": "native-checkpoint-sandbox-result/1", "bootstrap_sha256": pin,
            "observation": {"schema": "alpha-native-checkpoint-content-observation-v1", "inventory_sha256": pin,
                "volume_id": "vo-test", "mount_path": "/mnt/native-checkpoints",
                "grant_sha256": reference(&canonical_record_bytes(&grant).unwrap()).sha256,
                "verified_bytes": 27, "content_verified": true, "load_verified": false, "observations": rows}});
        let raw = canonical_record_bytes(&value).unwrap();
        assert_eq!(
            verify(&spec, &spec_pin, &pin, &raw).unwrap(),
            reference(&raw)
        );
        for (key, wrong) in [
            ("content_sha256", json!("b".repeat(64))),
            ("load_verified", json!(true)),
            ("arm", json!("complete_evidence")),
            ("verified_bytes", json!(8)),
        ] {
            let mut changed = value.clone();
            changed["observation"]["observations"][0][key] = wrong;
            assert!(verify(
                &spec,
                &spec_pin,
                &pin,
                &canonical_record_bytes(&changed).unwrap()
            )
            .is_err());
        }
        assert!(verify(&spec, &spec_pin, &"b".repeat(64), &raw).is_err());
        assert!(verify(&spec, &"b".repeat(64), &pin, &raw).is_err());
    }
}
