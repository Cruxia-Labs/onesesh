//! Original SDK terminal frames for the corrected setup. Only a complete successful
//! report can count toward the six-step setup. Failed results retain their paid hold.
use super::*;

fn public_report(r: &Value, role: &str, input_sha: &str) -> Result<(), LabError> {
    let asset = &r["asset"];
    let root = format!("/__modal/volumes/{ASSETS}");
    let logical = string(asset, "logical_view")?;
    let covering = string(asset, "covering_mount")?;
    check(
        matches!(logical, "same_plain_directory" | "exact_alias")
            && (matches!(covering, "/__modal" | "/__modal/volumes") || covering == root),
    )?;
    let expected_asset = json!({"schema":"olmo-asset-placement-observation/2",
        "selection_sha256":"6fcbcac548fce79f4132ac9c787fa8cbcde13f723694360c6fa119214cad2ea8",
        "volume_id":ASSETS,"asset_root":root,"logical_view":logical,"covering_mount":covering,
        "provider_mount_request_verified_by_guest":false,"worker_uid":10001,"mounted_read_only":true,
        "sample":{"path":"config.json","size_bytes":623,
        "sha256":"3dc581384d61b3366fc34a95d12c20e595014ea62352469c17c3e3a77f32882a"},
        "remaining_assets_verified":false,"model_loaded":false});
    workspace_report(
        r,
        role,
        input_sha,
        "olmo-verified-workspace-guest/1",
        expected_asset,
    )
}

pub(super) fn public_sample_report(r: &Value, role: &str, input_sha: &str) -> Result<(), LabError> {
    let asset = json!({"schema":"olmo-public-model-sample/1","public_root":"/assets/olmo",
        "worker_uid":10001,"sample":{"path":"config.json","size_bytes":623,
        "sha256":"3dc581384d61b3366fc34a95d12c20e595014ea62352469c17c3e3a77f32882a"}});
    workspace_report(r, role, input_sha, "olmo-verified-workspace-guest/2", asset)
}

fn workspace_report(
    r: &Value,
    role: &str,
    input_sha: &str,
    schema: &str,
    expected_asset: Value,
) -> Result<(), LabError> {
    let child = "onesesh-olmo-work-v1";
    let public = schema == "olmo-verified-workspace-guest/2";
    let directories = [
        ("scratch", SCRATCH, "/scratch/olmo"),
        ("publication", PUBLICATION, "/published/olmo"),
    ]
    .map(|(role, volume, path)| {
        let workspace = if public {
            format!("{path}/{child}")
        } else {
            format!("/__modal/volumes/{volume}/{child}")
        };
        json!({
        "role":role,"volume_id":volume,"workspace":workspace,
        "uid":10001,"gid":10001,"mode":448,"empty":true})
    });
    let prepare = role == "prepare";
    let mut expected = json!({"schema":schema,"role":role,"input_sha256":input_sha,
        "acting_uid":if prepare{0}else{10001},"child_name":child,"directories":directories,"asset":expected_asset,
        "provider_sync":prepare});
    if public {
        expected["public_worker_reopened"] = json!(!prepare);
        expected["installed_worker_directory_check"] = json!(!prepare);
    } else {
        expected["installed_worker_opened"] = json!(!prepare);
    }
    check(r == &expected)
}

// Modal SDK 1.4.2 deterministic protobuf. Build the fixed request around the
// two already hashed argv payloads. Additional mounts, env, secrets or GPU
// fields change the original bytes even if a release supplies their digest.
fn check_create_request(
    raw: &[u8],
    role: &str,
    input_sha: &str,
    guest_sha: &str,
) -> Result<(), LabError> {
    check_named_create(raw, role, input_sha, guest_sha, "olmo-verified")
}

pub(super) fn check_named_create(
    raw: &[u8],
    role: &str,
    input_sha: &str,
    guest_sha: &str,
    prefix: &str,
) -> Result<(), LabError> {
    let top = Packet::parse(raw)?;
    let sb = Packet::parse(top.bytes(2)?)?;
    let args = sb.repeated(1)?;
    let mut expected = Vec::new();
    if role == "verify" {
        for word in [
            "/usr/bin/setpriv",
            "--reuid=10001",
            "--regid=10001",
            "--clear-groups",
            "--no-new-privs",
        ] {
            bytes(&mut expected, 1, word.as_bytes());
        }
    }
    let index = if role == "verify" { 9 } else { 4 };
    check(
        args.len() == index + 4
            && sha(args[index]) == guest_sha
            && sha(args[index + 2]) == input_sha,
    )?;
    for word in ["/opt/venv/bin/python", "-I", "-B", "-c"] {
        bytes(&mut expected, 1, word.as_bytes());
    }
    for word in [
        args[index],
        role.as_bytes(),
        args[index + 2],
        input_sha.as_bytes(),
    ] {
        bytes(&mut expected, 1, word);
    }
    bytes(&mut expected, 3, IMAGE.as_bytes());
    let mut resources = Vec::new();
    for (field, value) in [(2, 256), (3, 125), (5, 256), (7, 125)] {
        number(&mut resources, field, value);
    }
    bytes(&mut expected, 5, &resources);
    number(&mut expected, 7, 120);
    for (vol, path, readonly) in [
        (SCRATCH, "/scratch/olmo", false),
        (PUBLICATION, "/published/olmo", false),
        (ASSETS, "/assets/olmo", true),
    ] {
        let mut mount = scalar(1, vol);
        bytes(&mut mount, 2, path.as_bytes());
        if readonly {
            number(&mut mount, 4, 1);
        }
        bytes(&mut expected, 13, &mount);
    }
    let mut net = Vec::new();
    number(&mut net, 1, 2);
    bytes(&mut expected, 22, &net);
    bytes(&mut expected, 28, b"gvisor");
    let label = hash(&json!([guest_sha, input_sha]))?;
    let name = format!("{prefix}-{role}-{}", &label[..24]);
    bytes(&mut expected, 30, name.as_bytes());
    let mut full = scalar(1, APP);
    bytes(&mut full, 2, &expected);
    check(full == raw)
}

/// Unknown or unrelated stderr remains private even when the SDK independently
/// establishes a terminal failure. Return only the worker's allowlisted record.
fn failure_diagnostic(stderr: &[u8], role: &str) -> Option<Value> {
    let body = stderr.strip_suffix(b"\n")?;
    if body.len() > 2048 {
        return None;
    }
    let d: Value = serde_json::from_slice(body).ok()?;
    keys(
        &d,
        &[
            "schema",
            "role",
            "phase",
            "storage_role",
            "condition",
            "errno",
            "steps",
        ],
    )
    .ok()?;
    if canonical_record_bytes(&d).ok()?.as_slice() != body
        || d["schema"] != "olmo-verified-workspace-failure/2"
        || d["role"] != role
    {
        return None;
    }
    let phase = d["phase"].as_str()?;
    let phase_valid = match phase {
        "input" | "asset_preflight" | "volume_binding" | "workspace_verify" => true,
        "workspace_prepare" | "volume_sync" => role == "prepare",
        "installed_worker_open" => role == "verify",
        _ => false,
    };
    let storage = &d["storage_role"];
    let condition = d["condition"].as_str()?;
    if !phase_valid
        || !(storage.is_null()
            || matches!(storage.as_str(), Some("scratch" | "publication" | "assets")))
        || !(d["errno"].is_null() || d["errno"].as_u64().is_some_and(|n| (1..=4095).contains(&n)))
        || !matches!(
            condition,
            "os_error"
                | "check_failed"
                | "subprocess_failed"
                | "alias_target"
                | "alias_identity"
                | "covering_mount"
                | "mount_protection"
                | "sample_metadata"
                | "sample_digest"
                | "identity_changed"
                | "alias_type"
                | "foreign_marker"
                | "marker_metadata"
                | "marker_digest"
                | "parent_ownership"
                | "marker_ownership"
                | "workspace_ownership"
                | "unexpected_entries"
                | "worker_path"
                | "selection"
        )
    {
        return None;
    }
    let steps = d["steps"].as_array()?;
    let expected = if role == "prepare" {
        json!([
            "asset_check",
            ["scratch", "mkdir_intent"],
            ["scratch", "prepared"],
            ["publication", "mkdir_intent"],
            ["publication", "prepared"],
            ["scratch", "sync_returned"],
            ["publication", "sync_returned"]
        ])
    } else {
        json!([
            "asset_check",
            ["scratch", "empty_workspace_verified"],
            ["publication", "empty_workspace_verified"]
        ])
    };
    expected
        .as_array()?
        .as_slice()
        .starts_with(steps)
        .then_some(d)
}

pub fn verify_workspace(
    original: &Value,
    role: &str,
    input_sha: &str,
    guest_sha: &str,
    request_sha: &str,
    request_bytes: usize,
) -> Result<Value, LabError> {
    verify_version(
        original,
        role,
        input_sha,
        guest_sha,
        request_sha,
        request_bytes,
        false,
    )
}

pub fn verify_public_workspace(
    original: &Value,
    role: &str,
    input_sha: &str,
    guest_sha: &str,
    request_sha: &str,
    request_bytes: usize,
) -> Result<Value, LabError> {
    verify_version(
        original,
        role,
        input_sha,
        guest_sha,
        request_sha,
        request_bytes,
        true,
    )
}

fn verify_version(
    original: &Value,
    role: &str,
    input_sha: &str,
    guest_sha: &str,
    request_sha: &str,
    request_bytes: usize,
    public_sample: bool,
) -> Result<Value, LabError> {
    keys(
        original,
        &[
            "schema",
            "role",
            "input_sha256",
            "consumption_head",
            "request_sha256",
            "guest_sha256",
            "sandbox_id",
            "task_id",
            "success",
            "result_status",
            "exitcode",
            "create_proof",
            "task_proof",
            "wait_proof",
            "stdout_proof",
            "stderr_proof",
            "stdout_sha256",
            "stderr_sha256",
            "report",
        ],
    )?;
    check(
        matches!(role, "prepare" | "verify")
            && original["schema"]
                == (if public_sample {
                    "olmo-verified-workspace-terminal/2"
                } else {
                    "olmo-verified-workspace-terminal/1"
                })
            && original["role"] == role
            && original["input_sha256"] == input_sha
            && original["request_sha256"] == request_sha
            && original["guest_sha256"] == guest_sha
            && canonical_record_bytes(original)?.len() <= 65536,
    )?;
    validate_digest(string(original, "consumption_head")?)?;
    let raw = unhex(&original["create_proof"]["request_hex"], request_bytes)?;
    check_create_request(&raw, role, input_sha, guest_sha)?;
    let mut terminal =
        diagnostic::verify_bound_terminal(original, request_sha, request_bytes, |r| {
            if public_sample {
                public_sample_report(r, role, input_sha)
            } else {
                public_report(r, role, input_sha)
            }
        })?;
    if terminal["success"] == false {
        let stderr = diagnostic::stream(
            &original["stderr_proof"],
            string(original, "sandbox_id")?,
            string(original, "task_id")?,
            2,
        )?;
        terminal["failure_diagnostic"] = failure_diagnostic(&stderr, role).unwrap_or(Value::Null);
    }
    Ok(terminal)
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn corrected_workspace_failure_exposes_only_known_canonical_guest_diagnostic() {
        let good = json!({"schema":"olmo-verified-workspace-failure/2","role":"prepare","phase":"asset_preflight",
                  "storage_role":"assets","condition":"sample_digest","errno":Value::Null,"steps":["asset_check"]});
        let line = |r: &Value| {
            let mut b = canonical_record_bytes(r).unwrap();
            b.push(b'\n');
            b
        };
        assert_eq!(
            failure_diagnostic(&line(&good), "prepare"),
            Some(good.clone())
        );
        for (key, value) in [
            ("role", json!("verify")),
            ("phase", json!("unclassified explanation")),
            ("condition", json!("arbitrary error")),
            ("errno", json!(4096)),
            ("storage_role", json!("foreign-volume")),
            ("steps", json!(["asset_check", ["scratch", "undisclosed"]])),
            ("alias_target", json!("opaque target")),
        ] {
            let mut wrong = good.clone();
            wrong[key] = value;
            assert!(
                failure_diagnostic(&line(&wrong), "prepare").is_none(),
                "{key}"
            );
        }
        assert!(failure_diagnostic(b"external error or signed data", "prepare").is_none());
    }
}
