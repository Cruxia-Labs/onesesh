//! Verify the supervised SDK originals of one read-only namespace inspection.
use super::*;
use crate::olmo_setup::mount_layout::{GUEST_SHA, REQUEST_SHA};

fn errno(v: &Value) -> bool {
    v.is_null() || v.as_u64().is_some_and(|n| (1..4096).contains(&n))
}

fn public_report(r: &Value) -> Result<(), LabError> {
    keys(r, &["schema", "mountinfo_errno", "components"])?;
    check(r["schema"] == "olmo-mount-layout-diagnostic/1" && errno(&r["mountinfo_errno"]))?;
    let paths = [
        "/",
        "/scratch",
        "/scratch/olmo",
        "/published",
        "/published/olmo",
    ];
    let rows = r["components"].as_array().ok_or_else(bad)?;
    check(rows.len() == paths.len())?;
    let mut accessible = BTreeMap::new();
    for (row, path) in rows.iter().zip(paths) {
        let mut names = vec![
            "path",
            "is_mountpoint",
            "lstat_type",
            "lstat_errno",
            "nofollow_dir_open_errno",
        ];
        check(
            row["path"] == path
                && (if r["mountinfo_errno"].is_null() {
                    row["is_mountpoint"].is_boolean()
                } else {
                    row["is_mountpoint"].is_null()
                }),
        )?;
        let parent = match path {
            "/scratch/olmo" => "/scratch",
            "/published/olmo" => "/published",
            _ => "/",
        };
        if path != "/" && accessible.get(parent) != Some(&true) {
            names.push("checks_blocked_by_parent");
            check(
                row["checks_blocked_by_parent"] == parent
                    && ["lstat_type", "lstat_errno", "nofollow_dir_open_errno"]
                        .iter()
                        .all(|k| row[k].is_null()),
            )?;
        } else {
            let op = row["nofollow_dir_open_errno"].as_u64().ok_or_else(bad)?;
            check(
                op < 4096
                    && errno(&row["lstat_errno"])
                    && row["lstat_type"].is_null() != row["lstat_errno"].is_null(),
            )?;
            if !row["lstat_type"].is_null() {
                check(matches!(
                    row["lstat_type"].as_str(),
                    Some(
                        "directory"
                            | "regular_file"
                            | "symlink"
                            | "fifo"
                            | "socket"
                            | "character_device"
                            | "block_device"
                            | "unknown"
                    )
                ))?;
            }
            if row["lstat_type"] == "symlink" {
                names.push("symlink_target_is_mountpoint");
                if let Some(err) = row.get("symlink_resolution_errno") {
                    names.push("symlink_resolution_errno");
                    check(
                        !err.is_null()
                            && errno(err)
                            && row["symlink_target_is_mountpoint"].is_null(),
                    )?;
                } else {
                    check(if r["mountinfo_errno"].is_null() {
                        row["symlink_target_is_mountpoint"].is_boolean()
                    } else {
                        row["symlink_target_is_mountpoint"].is_null()
                    })?;
                }
            }
        }
        keys(row, &names)?;
        accessible.insert(path, row["nofollow_dir_open_errno"] == 0);
    }
    Ok(())
}

pub(super) fn stream(row: &Value, sb: &str, task: &str, fd: u64) -> Result<Vec<u8>, LabError> {
    keys(
        row,
        &[
            "method",
            "request_sha256",
            "response_hex",
            "response_sha256s",
        ],
    )?;
    let mut req = scalar(1, sb);
    number(&mut req, 2, fd);
    float(&mut req, 3, 5.0);
    check(row["method"] == "SandboxGetLogs" && row["request_sha256"] == sha(&req))?;
    let mut data = Vec::new();
    let mut eof = false;
    for raw in packets(row, "response_hex", "response_sha256s", 32, 32768)? {
        check(!eof)?;
        let batch = Packet::parse(&raw)?;
        check(batch.bytes(1)?.is_empty() || batch.bytes(1)? == task.as_bytes())?;
        for item in batch.repeated(2)? {
            let msg = Packet::parse(item)?;
            check(msg.int(8)? == 0 || msg.int(8)? == fd)?;
            let bytes = msg.bytes(1)?;
            check(bytes.len() <= 8192 - data.len())?;
            data.extend_from_slice(bytes);
        }
        check(batch.int(14)? <= 1)?;
        eof = batch.int(14)? == 1;
    }
    check(eof)?;
    Ok(data)
}

// Modal may include an opaque length-delimited field 2 in a create acknowledgement.
// It carries no verified identity here. Keep the digest of the entire original and
// bind exactly one field 1 to the independently checked task, wait and log requests.
fn create_ack(raw: &[u8], sandbox: &str) -> Result<(), LabError> {
    let ack = Packet::parse(raw)?;
    check(
        ack.0.iter().all(|(tag, _)| matches!(tag, 1 | 2))
            && ack.bytes(1)? == sandbox.as_bytes()
            && matches!(ack.one(2)?, None | Some(Field::Bytes(_))),
    )
}

pub fn verify_diagnostic(original: &Value) -> Result<Value, LabError> {
    let mut names = PROOF_KEYS.to_vec();
    names.push("report");
    keys(original, &names)?;
    check(
        original["schema"] == "olmo-mount-layout-terminal/1"
            && original["request_sha256"] == REQUEST_SHA
            && original["guest_sha256"] == GUEST_SHA
            && canonical_record_bytes(original)?.len() <= 65536,
    )?;
    verify_bound_terminal(original, REQUEST_SHA, 3914, public_report)
}

pub(super) const PROOF_KEYS: &[&str] = &[
    "schema",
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
];

pub(super) fn verified_streams(
    original: &Value,
    request_sha: &str,
    request_bytes: usize,
) -> Result<(Vec<u8>, Vec<u8>), LabError> {
    let sb = string(original, "sandbox_id")?;
    let task = string(original, "task_id")?;
    check(
        id(sb, "sb-")
            && id(task, "ta-")
            && !["sb-erOBX1MmYrmRDCaej8Eqib", "sb-kCDcjP04uKBqioz3Zv85Hc"].contains(&sb)
            && ![
                "ta-01M8EZ6DRR9S477AYSCA4RC8CS",
                "ta-01M88FRV58PCYYEQ48RAW9GZ9S",
            ]
            .contains(&task),
    )?;
    let create = &original["create_proof"];
    let req = unhex(&create["request_hex"], request_bytes)?;
    check(req.len() == request_bytes && sha(&req) == request_sha)?;
    create_ack(&unary(create, "SandboxCreate", &req)?, sb)?;
    let mut task_req = scalar(1, sb);
    float(&mut task_req, 2, 120.0);
    number(&mut task_req, 3, 1);
    let task_raw = unary(&original["task_proof"], "SandboxGetTaskId", &task_req)?;
    check(Packet::parse(&task_raw)?.bytes(1)? == task.as_bytes())?;
    let wait = &original["wait_proof"];
    keys(
        wait,
        &[
            "method",
            "request_sha256",
            "response_sha256",
            "response_hex",
        ],
    )?;
    let mut wr = scalar(1, sb);
    float(&mut wr, 2, 120.0);
    let raw = unhex(&wait["response_hex"], 16384)?;
    check(
        wait["method"] == "SandboxWait"
            && wait["request_sha256"] == sha(&wr)
            && wait["response_sha256"] == sha(&raw),
    )?;
    let result = Packet::parse(Packet::parse(&raw)?.bytes(1)?)?;
    let status = result.int(1)?;
    let code = result.int(3)? as i64;
    let success = status == 1 && code == 0;
    check(
        (1..=7).contains(&status)
            && original["result_status"] == status
            && original["exitcode"] == code
            && original["success"] == success,
    )?;
    let stdout = stream(&original["stdout_proof"], sb, task, 1)?;
    let stderr = stream(&original["stderr_proof"], sb, task, 2)?;
    check(original["stdout_sha256"] == sha(&stdout) && original["stderr_sha256"] == sha(&stderr))?;
    Ok((stdout, stderr))
}

pub(super) fn verify_bound_terminal(
    original: &Value,
    request_sha: &str,
    request_bytes: usize,
    report_check: impl FnOnce(&Value) -> Result<(), LabError>,
) -> Result<Value, LabError> {
    let (stdout, stderr) = verified_streams(original, request_sha, request_bytes)?;
    if original["success"] == true {
        let report = &original["report"];
        report_check(report)?;
        let mut expected = canonical_record_bytes(report)?;
        expected.push(b'\n');
        check(stderr.is_empty() && stdout == expected)?;
    } else {
        check(original["report"].is_null())?;
    }
    Ok(
        json!({"sandbox_id":original["sandbox_id"],"task_id":original["task_id"],"success":original["success"],
            "result_status":original["result_status"],"exitcode":original["exitcode"],
            "original_sha256":hash(original)?,"report":original["report"]}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mount_layout_accepts_one_opaque_create_field_preserving_exact_identity_and_raw_hash() {
        let fixtures: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_mount_layout_sdk_v1.json"
        ))
        .unwrap();
        let mut original = fixtures["success"].clone();
        let mut raw = scalar(1, "sb-fixture");
        bytes(&mut raw, 2, b"generated opaque annotation");
        let encode_hex =
            |value: &[u8]| value.iter().map(|b| format!("{b:02x}")).collect::<String>();
        original["create_proof"]["response_hex"] = json!(encode_hex(&raw));
        assert!(verify_diagnostic(&original).is_err()); // Previous hash does not cover the extension.
        original["create_proof"]["response_sha256"] = json!(sha(&raw));
        let verified = verify_diagnostic(&original).unwrap();
        assert_eq!(verified["original_sha256"], hash(&original).unwrap());
        assert_eq!(verified["report"], fixtures["success"]["report"]);

        let mut duplicate_sandbox = raw.clone();
        bytes(&mut duplicate_sandbox, 1, b"sb-other");
        assert!(create_ack(&duplicate_sandbox, "sb-fixture").is_err());
        assert!(create_ack(&raw, "sb-other").is_err());
        bytes(&mut raw, 2, b"another");
        assert!(create_ack(&raw, "sb-fixture").is_err());
        let mut wrong_type = scalar(1, "sb-fixture");
        number(&mut wrong_type, 2, 7);
        assert!(create_ack(&wrong_type, "sb-fixture").is_err());
    }

    #[test]
    fn mount_layout_reopens_complete_sdk_results_and_rejects_relabeling() {
        let original: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_mount_layout_sdk_v1.json"
        ))
        .unwrap();
        for label in ["success", "failure"] {
            let o = &original[label];
            let result = verify_diagnostic(o).unwrap();
            assert_eq!(result["success"], label == "success");
            assert_eq!(result["sandbox_id"], "sb-fixture");
            for key in [
                "request_sha256",
                "guest_sha256",
                "stdout_sha256",
                "sandbox_id",
                "task_id",
            ] {
                let mut wrong = o.clone();
                wrong[key] = json!("different");
                assert!(verify_diagnostic(&wrong).is_err(), "{label}/{key}");
            }
        }
        let mut wrong = original["success"].clone();
        wrong["report"]["components"][0]["lstat_type"] = json!("symlink");
        assert!(verify_diagnostic(&wrong).is_err());
        let mut crossed = original["success"].clone();
        crossed["stderr_proof"] = original["failure"]["stderr_proof"].clone();
        assert!(verify_diagnostic(&crossed).is_err());
    }
}
