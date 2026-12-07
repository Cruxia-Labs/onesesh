//! Closed receipt format for a permission correction followed by a fresh worker reopen.
use super::*;
use crate::olmo_setup::{bound_workspace::request_name_prefix, volume_markers::CpuRequest};

const ROLES: [&str; 2] = ["scratch", "publication"];
const NO_ROLE: &[&str] = &["scratch", "publication", "assets"];

fn allowed(value: &Value, names: &[&str]) -> bool {
    value.as_str().is_some_and(|v| names.contains(&v))
}
fn errno(value: &Value) -> bool {
    value.is_null() || value.as_u64().is_some_and(|n| (1..=4095).contains(&n))
}

fn correction(report: &Value, complete: bool) -> Result<(), LabError> {
    keys(report, &["schema", "outcome", "failure", "roles"])?;
    check(
        report["schema"] == "olmo-marker-permission-correction/1"
            && report["outcome"] == if complete { "verified" } else { "stopped" },
    )?;
    let failure = &report["failure"];
    if complete {
        check(failure.is_null())?;
    } else {
        keys(failure, &["phase", "role", "reason", "errno"])?;
        check(
            (failure["role"].is_null() || allowed(&failure["role"], &ROLES))
                && allowed(
                    &failure["phase"],
                    &[
                        "identity",
                        "preflight",
                        "before_chmod",
                        "chmod",
                        "protected_check",
                        "file_fsync",
                        "parent_fsync",
                        "volume_sync",
                        "final_check",
                    ],
                )
                && allowed(
                    &failure["reason"],
                    &[
                        "enrollment",
                        "unexpected_marker",
                        "parent_metadata",
                        "parent_identity",
                        "unexpected_entries",
                        "marker_changed",
                        "marker_digest",
                        "root_required",
                        "roles_overlap",
                        "os_error",
                        "check_failed",
                    ],
                )
                && errno(&failure["errno"]),
        )?;
    }
    let rows = report["roles"].as_array().ok_or_else(bad)?;
    check(rows.len() == 2)?;
    for (index, (row, role)) in rows.iter().zip(ROLES).enumerate() {
        keys(
            row,
            &[
                "role",
                "mode_before",
                "action",
                "protected_verified",
                "file_fsync",
                "parent_fsync",
                "volume_sync",
                "final_mode",
            ],
        )?;
        let before = &row["mode_before"];
        let action = &row["action"];
        check(
            row["role"] == role
                && (before.is_null() || before == 438 || before == 292)
                && (action == "not_attempted"
                    || (before == 438 && allowed(action, &["chmod_attempted", "chmod_returned"]))
                    || (before == 292 && action == "already_0444")),
        )?;
        let mut previous = allowed(action, &["chmod_returned", "already_0444"]);
        for field in [
            "protected_verified",
            "file_fsync",
            "parent_fsync",
            "volume_sync",
        ] {
            let value = row[field].as_bool().ok_or_else(bad)?;
            check(previous || !value)?;
            previous = value;
        }
        check(row["final_mode"].is_null() || (previous && row["final_mode"] == 292))?;
        if complete {
            check(row["final_mode"] == 292)?;
        }
        if index == 1 && action != "not_attempted" {
            check(rows[0]["volume_sync"] == true)?;
        }
        if !row["final_mode"].is_null() {
            check(rows[1]["volume_sync"] == true)?;
        }
    }
    Ok(())
}

fn success(report: &Value, role: &str, input: &str, pins: &[String; 2]) -> Result<(), LabError> {
    let mut base = report.clone();
    let obj = base.as_object_mut().ok_or_else(bad)?;
    check(obj.remove("schema") == Some(json!("olmo-protected-workspace-guest/1")))?;
    let permissions = obj.remove("marker_permissions").ok_or_else(bad)?;
    if role == "prepare" {
        correction(&permissions, true)?;
    } else {
        check(permissions.is_null())?;
    }
    let markers: Vec<Value> = ROLES
        .iter()
        .zip(pins)
        .zip([118, 122])
        .map(|((name, pin), size)| json!({"role":name,"content_sha256":pin,"size":size,"mode":292}))
        .collect();
    check(obj.remove("protected_markers") == Some(json!(markers)))?;
    obj.insert("schema".into(), json!("olmo-verified-workspace-guest/2"));
    workspace::public_sample_report(&base, role, input)
}

/// Failure originals are private. Project only genuine canonical guest reports with
/// enumerated operations, including completed operations preceding a later error.
fn failure(stderr: &[u8], role: &str) -> Option<Value> {
    let raw = stderr.strip_suffix(b"\n")?;
    if raw.len() > 8192 {
        return None;
    }
    let d: Value = serde_json::from_slice(raw).ok()?;
    keys(
        &d,
        &[
            "schema",
            "role",
            "steps",
            "phase",
            "storage_role",
            "condition",
            "errno",
            "marker_permissions",
        ],
    )
    .ok()?;
    if canonical_record_bytes(&d).ok()?.as_slice() != raw
        || d["schema"] != "olmo-protected-workspace-failure/1"
        || d["role"] != role
        || !errno(&d["errno"])
        || !(d["storage_role"].is_null() || allowed(&d["storage_role"], NO_ROLE))
    {
        return None;
    }
    let phase = d["phase"].as_str()?;
    let prepare = role == "prepare";
    let before_work = matches!(phase, "input" | "asset_preflight" | "marker_permissions");
    let valid_phase = matches!(
        phase,
        "input"
            | "asset_preflight"
            | "workspace_preflight"
            | "workspace_marker"
            | "child_open"
            | "child_check"
            | "final_workspace_check"
            | "final_marker_check"
    ) || (prepare
        && matches!(
            phase,
            "marker_permissions"
                | "child_mkdir"
                | "child_chmod"
                | "child_chown"
                | "child_fsync"
                | "parent_fsync"
                | "workspace_sync"
        ))
        || (!prepare && phase == "installed_worker_open");
    if !valid_phase {
        return None;
    }
    let perms = &d["marker_permissions"];
    if phase == "marker_permissions" {
        correction(perms, false).ok()?;
        let f = &perms["failure"];
        if f["role"] != d["storage_role"]
            || f["reason"] != d["condition"]
            || f["errno"] != d["errno"]
        {
            return None;
        }
    } else {
        if !allowed(
            &d["condition"],
            &[
                "os_error",
                "check_failed",
                "subprocess_failed",
                "alias_target",
                "alias_identity",
                "covering_mount",
                "mount_protection",
                "sample_metadata",
                "sample_digest",
                "identity_changed",
                "alias_type",
                "foreign_marker",
                "marker_metadata",
                "marker_digest",
                "parent_ownership",
                "marker_ownership",
                "workspace_ownership",
                "unexpected_entries",
                "worker_path",
                "selection",
                "marker_mode",
            ],
        ) {
            return None;
        }
        if !prepare || before_work {
            if !perms.is_null() {
                return None;
            }
        } else {
            correction(perms, true).ok()?;
        }
    }
    let steps = d["steps"].as_array()?;
    let mut expected = vec![json!("asset_check")];
    if !before_work {
        let labels = if prepare {
            &[
                "mkdir_intent",
                "mkdir_returned",
                "chmod_returned",
                "chown_returned",
                "file_synced",
                "prepared",
            ][..]
        } else {
            &["empty_workspace_verified"][..]
        };
        for name in ROLES {
            expected.extend(labels.iter().map(|label| json!([name, label])));
        }
        if prepare {
            expected.extend(ROLES.map(|name| json!([name, "sync_returned"])));
        }
    }
    (expected.starts_with(steps) && (phase == "input" || !steps.is_empty())).then_some(d)
}

pub fn verify_protected_workspace(
    original: &Value,
    role: &str,
    input: &str,
    pins: &[String; 2],
    req: &CpuRequest,
) -> Result<Value, LabError> {
    let mut fields = diagnostic::PROOF_KEYS.to_vec();
    fields.extend(["role", "input_sha256", "report"]);
    keys(original, &fields)?;
    check(
        matches!(role, "prepare" | "verify")
            && original["schema"] == "olmo-protected-workspace-terminal/1"
            && original["role"] == role
            && original["input_sha256"] == input
            && original["guest_sha256"] == req.guest_sha256
            && original["request_sha256"] == req.request_sha256
            && canonical_record_bytes(original)?.len() <= 131_072,
    )?;
    validate_digest(string(original, "consumption_head")?)?;
    let prefix = request_name_prefix(&req.guest_sha256, input)?;
    let wire = unhex(&original["create_proof"]["request_hex"], req.request_bytes)?;
    workspace::check_named_create(&wire, role, input, &req.guest_sha256, prefix)?;
    let mut terminal = diagnostic::verify_bound_terminal(
        original,
        &req.request_sha256,
        req.request_bytes,
        |report| success(report, role, input, pins),
    )?;
    if terminal["success"] == false {
        let stderr = diagnostic::stream(
            &original["stderr_proof"],
            string(original, "sandbox_id")?,
            string(original, "task_id")?,
            2,
        )?;
        terminal["failure_diagnostic"] = failure(&stderr, role).unwrap_or(Value::Null);
    }
    Ok(terminal)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn report() -> Value {
        let frames: Value = serde_json::from_str(include_str!(
            "../../lab-store/tests/fixtures/olmo_bound_workspace_generated_v2.json"
        ))
        .unwrap();
        frames["prepare"]["report"]["marker_permissions"].clone()
    }
    fn line(value: &Value) -> Vec<u8> {
        let mut out = canonical_record_bytes(value).unwrap();
        out.push(b'\n');
        out
    }
    #[test]
    fn bound_workspace_retains_partial_permission_change_and_failed_sync() {
        let mut correction_report = report();
        correction_report["outcome"] = json!("stopped");
        correction_report["failure"] =
            json!({"phase":"volume_sync","role":"publication","reason":"os_error","errno":5});
        correction_report["roles"][0]["final_mode"] = Value::Null;
        correction_report["roles"][1]["final_mode"] = Value::Null;
        correction_report["roles"][1]["volume_sync"] = json!(false);
        let mut d = json!({"schema":"olmo-protected-workspace-failure/1","role":"prepare","phase":"marker_permissions","storage_role":"publication",
            "condition":"os_error","errno":5,"steps":["asset_check"],"marker_permissions":correction_report});
        assert_eq!(failure(&line(&d), "prepare").unwrap(), d);
        assert!(failure(&line(&d), "verify").is_none());
        d["marker_permissions"]["roles"][0]["final_mode"] = json!(292);
        assert!(failure(&line(&d), "prepare").is_none());
        d["marker_permissions"]["roles"][0]["final_mode"] = Value::Null;
        d["marker_permissions"]["failure"]["reason"] = json!("unexpected freeform text");
        assert!(failure(&line(&d), "prepare").is_none());
    }
    #[test]
    fn bound_workspace_child_failure_records_completed_correction_without_credit() {
        let mut d = json!({"schema":"olmo-protected-workspace-failure/1","role":"prepare","phase":"child_chown","storage_role":"scratch",
            "condition":"os_error","errno":1,"steps":["asset_check",["scratch","mkdir_intent"],["scratch","mkdir_returned"],
            ["scratch","chmod_returned"]],"marker_permissions":report()});
        assert_eq!(failure(&line(&d), "prepare").unwrap(), d);
        d["steps"][2] = json!(["publication", "mkdir_returned"]);
        assert!(failure(&line(&d), "prepare").is_none());
        assert!(failure(b"unstructured private log\n", "prepare").is_none());
    }
}
