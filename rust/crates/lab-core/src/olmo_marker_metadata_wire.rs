//! Read-only interpretation of a retained marker inspection. The request and
//! start receipt must come from the caller's independently enrolled originals.
use super::*;

const GUEST: &str = "793a7cf6437cd4a5bf41881eb4ba566947983a6e5323306e4f86cad6a5e381fd";

pub struct MarkerMetadataBinding<'a> {
    pub consumption_head: &'a str,
    pub request_sha256: &'a str,
    pub request_bytes: usize,
    /// Enrolled marker content digests in scratch, publication order.
    pub marker_sha256s: [&'a str; 2],
}

fn check_request(raw: &[u8], binding: &MarkerMetadataBinding<'_>) -> Result<(), LabError> {
    for pin in binding.marker_sha256s {
        validate_digest(pin)?;
    }
    let packet = Packet::parse(raw)?;
    let definition = Packet::parse(packet.bytes(2)?)?;
    let args = definition.repeated(1)?;
    check(
        binding.marker_sha256s[0] != binding.marker_sha256s[1]
            && packet.bytes(1)? == APP.as_bytes()
            && definition.bytes(3)? == IMAGE.as_bytes()
            && args.len() == 7
            && args[..4] == [b"/opt/venv/bin/python".as_slice(), b"-I", b"-B", b"-c"]
            && sha(args[4]) == GUEST,
    )?;
    let mounts = definition.repeated(13)?;
    check(mounts.len() == 2)?;
    // The independently pinned request selects the name. Rebuild the complete
    // SDK sandbox definition so extra privileges, resources or mounts cannot
    // acquire this diagnostic interpretation through a misconfigured release.
    let mut expected = Vec::new();
    for word in &args {
        bytes(&mut expected, 1, word);
    }
    bytes(&mut expected, 3, IMAGE.as_bytes());
    let mut resources = Vec::new();
    for (field, limit) in [(2, 256), (3, 125), (5, 256), (7, 125)] {
        number(&mut resources, field, limit);
    }
    bytes(&mut expected, 5, &resources);
    number(&mut expected, 7, 120);
    for (i, (volume, path)) in [(SCRATCH, "/scratch/olmo"), (PUBLICATION, "/published/olmo")]
        .into_iter()
        .enumerate()
    {
        let mut mount = scalar(1, volume);
        bytes(&mut mount, 2, path.as_bytes());
        check(
            mounts[i] == mount
                && args[i + 5] == format!("olmo-root-v2-{}", binding.marker_sha256s[i]).as_bytes(),
        )?;
        bytes(&mut expected, 13, &mount);
    }
    let mut blocked = Vec::new();
    number(&mut blocked, 1, 2);
    bytes(&mut expected, 22, &blocked);
    bytes(&mut expected, 28, b"gvisor");
    let name = definition.bytes(30)?;
    let suffix = name
        .strip_prefix(b"olmo-marker-metadata-")
        .ok_or_else(bad)?;
    check(
        suffix.len() == 24
            && suffix
                .iter()
                .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')),
    )?;
    bytes(&mut expected, 30, name);
    let mut full = scalar(1, APP);
    bytes(&mut full, 2, &expected);
    check(raw == full)
}

fn uint(row: &Value, field: &str, max: u64) -> Result<u64, LabError> {
    row[field].as_u64().filter(|n| *n <= max).ok_or_else(bad)
}

fn role_report(row: &Value, role: &str, size: u64) -> Result<bool, LabError> {
    keys(row, &["role", "outcome", "errno", "parent", "marker"])?;
    check(row["role"] == role)?;
    let parent = &row["parent"];
    let marker = &row["marker"];
    if !parent.is_null() {
        keys(parent, &["uid", "gid", "mode", "vfs_readonly"])?;
        uint(parent, "uid", u32::MAX.into())?;
        uint(parent, "gid", u32::MAX.into())?;
        uint(parent, "mode", 0o7777)?;
        check(parent["vfs_readonly"].is_boolean())?;
    }
    let mut safe_entry = false;
    if !marker.is_null() {
        check(!parent.is_null())?;
        keys(
            marker,
            &[
                "type",
                "uid",
                "gid",
                "mode",
                "nlink",
                "size",
                "original_checks",
            ],
        )?;
        let kind = string(marker, "type")?;
        check(matches!(
            kind,
            "regular" | "directory" | "symlink" | "other"
        ))?;
        let uid = uint(marker, "uid", u32::MAX.into())?;
        uint(marker, "gid", u32::MAX.into())?;
        let mode = uint(marker, "mode", 0o7777)?;
        let nlink = uint(marker, "nlink", u64::MAX)?;
        let observed_size = uint(marker, "size", i64::MAX as u64)?;
        safe_entry = kind == "regular" && nlink == 1;
        check(
            marker["original_checks"]
                == json!({
                    "regular":kind == "regular","single_link":nlink == 1,"uid_zero":uid == 0,
                    "protected_mode":mode & 0o022 == 0,"expected_size":observed_size == size
                }),
        )?;
    }
    let outcome = string(row, "outcome")?;
    // os.close can raise after the guest has already recorded its outcome.
    let errno = &row["errno"];
    check(errno.is_null() || errno.as_u64().is_some_and(|v| (1..4096).contains(&v)))?;
    check(match outcome {
        "os_error" => !errno.is_null(),
        "metadata_observed" => safe_entry,
        "unsafe_entry" => !marker.is_null() && !safe_entry,
        "changed" => !marker.is_null(),
        _ => false,
    })?;
    Ok(outcome == "metadata_observed")
}

fn report_completed(report: &Value) -> Result<bool, LabError> {
    keys(report, &["schema", "roles"])?;
    let roles = report["roles"].as_array().ok_or_else(bad)?;
    check(report["schema"] == "olmo-public-marker-metadata/1" && roles.len() == 2)?;
    let scratch = role_report(&roles[0], "scratch", 118)?;
    let publication = role_report(&roles[1], "publication", 122)?;
    Ok(scratch && publication)
}

/// Preserve verified partial role measurements even when the guest exits one.
/// A backend failure without a recognized report retains only its public status.
pub fn verify_marker_metadata(
    original: &Value,
    binding: &MarkerMetadataBinding<'_>,
) -> Result<Value, LabError> {
    let mut names = diagnostic::PROOF_KEYS.to_vec();
    if original.get("report").is_some() {
        names.push("report");
    }
    keys(original, &names)?;
    validate_digest(binding.consumption_head)?;
    validate_digest(binding.request_sha256)?;
    check(
        original["schema"] == "olmo-marker-metadata-terminal/1"
            && original["consumption_head"] == binding.consumption_head
            && original["guest_sha256"] == GUEST
            && original["request_sha256"] == binding.request_sha256
            && (1..=16384).contains(&binding.request_bytes)
            && canonical_record_bytes(original)?.len() <= 131072,
    )?;
    let raw = unhex(
        &original["create_proof"]["request_hex"],
        binding.request_bytes,
    )?;
    check_request(&raw, binding)?;
    let (out, err) =
        diagnostic::verified_streams(original, binding.request_sha256, binding.request_bytes)?;
    let recovered = out.strip_suffix(b"\n").and_then(|raw| {
        let r = decode_record_json(raw).ok()?;
        let complete = report_completed(&r).ok()?;
        (canonical_record_bytes(&r).ok()?.as_slice() == raw).then_some((r, complete))
    });
    let status = (
        original["result_status"].as_u64(),
        original["exitcode"].as_i64(),
    );
    let (measurement_status, report) = match (status, recovered) {
        ((Some(1), Some(0)), Some((r, true))) if err.is_empty() => ("both_roles_observed", r),
        ((Some(2), Some(1)), Some((r, false))) if err.is_empty() => ("incomplete", r),
        _ if original["success"] == false => ("unreported", Value::Null),
        _ => return Err(bad()),
    };
    check(original.get("report").is_none_or(|echo| echo == &report))?;
    Ok(
        json!({"schema":"olmo-marker-metadata-observation/1","consumption_head":binding.consumption_head,
        "request_sha256":binding.request_sha256,"sandbox_id":original["sandbox_id"],"task_id":original["task_id"],
        "success":original["success"],"result_status":original["result_status"],"exitcode":original["exitcode"],
        "report":report,"measurement_status":measurement_status,"original_sha256":hash(original)?,"setup_credit":false}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Value {
        // The real offline Python renderer serialized the existing generated
        // public-workspace prepare fixture, with just its predecessor pin set
        // to that generated original. No historical marker grant is used.
        serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_marker_metadata_generated_request_v1.json"
        ))
        .unwrap()
    }

    fn binding(req: &Value) -> MarkerMetadataBinding<'_> {
        MarkerMetadataBinding {
            consumption_head: "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
            request_sha256: req["request_sha256"].as_str().unwrap(),
            request_bytes: req["request_bytes"].as_u64().unwrap() as usize,
            marker_sha256s: [
                req["markers"][0].as_str().unwrap(),
                req["markers"][1].as_str().unwrap(),
            ],
        }
    }

    fn layout_fixtures() -> Value {
        serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_mount_layout_sdk_v1.json"
        ))
        .unwrap()
    }

    fn row(role: &str, size: u64) -> Value {
        json!({"role":role,"outcome":"metadata_observed","errno":null,
            "parent":{"uid":0,"gid":0,"mode":493,"vfs_readonly":false},
            "marker":{"type":"regular","uid":0,"gid":0,"mode":292,"nlink":1,"size":size,
               "original_checks":{"regular":true,"single_link":true,"uid_zero":true,
                    "protected_mode":true,"expected_size":true}}})
    }

    fn mixed() -> Value {
        let mut scratch = row("scratch", 118);
        scratch["outcome"] = json!("os_error");
        scratch["errno"] = json!(2);
        scratch["marker"] = Value::Null;
        json!({"schema":"olmo-public-marker-metadata/1","roles":[scratch,row("publication",122)]})
    }

    fn stdout(original: &mut Value, data: &[u8]) {
        let mut item = Vec::new();
        bytes(&mut item, 1, data);
        number(&mut item, 8, 1);
        let mut batch = scalar(1, "ta-fixture");
        bytes(&mut batch, 2, &item);
        number(&mut batch, 14, 1);
        original["stdout_proof"]["response_hex"] =
            json!([batch.iter().map(|b| format!("{b:02x}")).collect::<String>()]);
        original["stdout_proof"]["response_sha256s"] = json!([sha(&batch)]);
        original["stdout_sha256"] = json!(sha(data));
    }

    fn terminal(req: &Value, label: &str, report: &Value) -> Value {
        let original = layout_fixtures();
        let mut result = original[label].clone();
        result["schema"] = json!("olmo-marker-metadata-terminal/1");
        result["guest_sha256"] = json!(GUEST);
        result["request_sha256"] = req["request_sha256"].clone();
        result["create_proof"]["request_sha256"] = req["request_sha256"].clone();
        result["create_proof"]["request_hex"] = req["request_hex"].clone();
        // The marker guest reports via stdout only, on both exits.
        result["stderr_proof"] = original["success"]["stderr_proof"].clone();
        result["stderr_sha256"] = original["success"]["stderr_sha256"].clone();
        result.as_object_mut().unwrap().remove("report");
        let mut line = canonical_record_bytes(report).unwrap();
        line.push(b'\n');
        stdout(&mut result, &line);
        result
    }

    #[test]
    fn marker_metadata_reopens_mixed_result_from_python_collector() {
        let original: Value = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_marker_metadata_collected_failure_v1.json"
        ))
        .unwrap();
        let req = request();
        let head = sha(b"generated-marker-admission");
        let expected = MarkerMetadataBinding {
            consumption_head: &head,
            ..binding(&req)
        };
        assert!(original.get("report").is_none());
        let result = verify_marker_metadata(&original, &expected).unwrap();
        assert_eq!(result["measurement_status"], "incomplete");
        assert_eq!(result["exitcode"], 1);
        assert_eq!(result["setup_credit"], false);
        let rows = result["report"]["roles"].as_array().unwrap();
        assert_eq!(
            (&rows[0]["role"], &rows[0]["errno"]),
            (&json!("scratch"), &json!(2))
        );
        assert!(rows[0]["marker"].is_null());
        assert_eq!(rows[1]["role"], "publication");
        assert_eq!(rows[1]["outcome"], "metadata_observed");
        assert_eq!(rows[1]["marker"]["original_checks"]["expected_size"], true);
    }

    #[test]
    fn marker_metadata_partial_measurement_comes_from_bound_worker_stdout() {
        let req = request();
        let expected = binding(&req);
        let report = mixed();
        let mut original = terminal(&req, "failure", &report);
        let verified = verify_marker_metadata(&original, &expected).unwrap();
        assert_eq!(verified["report"], report);
        assert_eq!(verified["measurement_status"], "incomplete");
        assert_eq!(verified["exitcode"], 1);
        assert_eq!(verified["success"], false);
        assert_eq!(verified["setup_credit"], false);
        assert_eq!(verified["original_sha256"], hash(&original).unwrap());
        original["report"] = report;
        verify_marker_metadata(&original, &expected).unwrap();
        original["report"]["roles"][0]["errno"] = json!(13);
        assert!(verify_marker_metadata(&original, &expected).is_err());
        original.as_object_mut().unwrap().remove("report");
        let mut wrong = binding(&req);
        wrong.marker_sha256s.swap(0, 1);
        assert!(verify_marker_metadata(&original, &wrong).is_err());
        original["task_id"] = json!("ta-another");
        assert!(verify_marker_metadata(&original, &expected).is_err());
        original["task_id"] = json!("ta-fixture");
        original["consumption_head"] = json!("d".repeat(64));
        assert!(verify_marker_metadata(&original, &expected).is_err());
    }

    #[test]
    fn marker_metadata_completed_measurement_can_disprove_the_original_predicate() {
        let req = request();
        let mut report = mixed();
        report["roles"][0] = row("scratch", 118);
        report["roles"][1]["marker"]["mode"] = json!(0o666);
        report["roles"][1]["marker"]["original_checks"]["protected_mode"] = json!(false);
        let result =
            verify_marker_metadata(&terminal(&req, "success", &report), &binding(&req)).unwrap();
        assert_eq!(result["measurement_status"], "both_roles_observed");
        assert_eq!(result["report"], report);
        assert_eq!(result["setup_credit"], false);
        report["roles"][1]["marker"]["original_checks"]["protected_mode"] = json!(true);
        assert!(
            verify_marker_metadata(&terminal(&req, "success", &report), &binding(&req)).is_err()
        );
    }

    #[test]
    fn marker_metadata_rejects_extra_request_fields_even_if_self_hashed() {
        let mut req = request();
        let mut wire = unhex(&req["request_hex"], 16384).unwrap();
        number(&mut wire, 99, 1);
        req["request_hex"] = json!(wire.iter().map(|b| format!("{b:02x}")).collect::<String>());
        req["request_bytes"] = json!(wire.len());
        req["request_sha256"] = json!(sha(&wire));
        assert!(
            verify_marker_metadata(&terminal(&req, "failure", &mixed()), &binding(&req)).is_err()
        );
    }

    #[test]
    fn marker_metadata_unknown_failure_output_stays_private_and_old_decoder_remains_strict() {
        let req = request();
        let mut original = terminal(&req, "failure", &mixed());
        stdout(&mut original, b"unrecognized private output\n");
        let result = verify_marker_metadata(&original, &binding(&req)).unwrap();
        assert_eq!(result["measurement_status"], "unreported");
        assert!(result["report"].is_null());
        assert!(!result.to_string().contains("private output"));
        original["stdout_sha256"] = json!("0".repeat(64));
        assert!(verify_marker_metadata(&original, &binding(&req)).is_err());

        let mut legacy = layout_fixtures()["failure"].clone();
        assert!(diagnostic::verify_diagnostic(&legacy).unwrap()["report"].is_null());
        let mut line = canonical_record_bytes(&mixed()).unwrap();
        line.push(b'\n');
        stdout(&mut legacy, &line);
        legacy["report"] = mixed();
        assert!(diagnostic::verify_diagnostic(&legacy).is_err());
        legacy["report"] = Value::Null;
        assert!(diagnostic::verify_diagnostic(&legacy).unwrap()["report"].is_null());
    }
}
