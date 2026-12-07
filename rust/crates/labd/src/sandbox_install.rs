//! Explicit administrative startup input, not provider origin or enrollment.
//! The sole startup Store later applies current canonical/proof/CAS checks.
//! No default path, discovery, network, mutation, logging or automatic action.
use lab_core::{Envelope, LabError};
use std::path::Path;

const MAX_COMMAND: usize = 256 * 1024;

fn refused() -> LabError {
    LabError::Invalid("Sandbox enrollment command unavailable or invalid".into())
}

/// Reads only an explicitly selected protected file. Its exact raw SHA-256 is
/// separate from the canonical Envelope request hash. Neither authenticates a
/// provider or mints the sealed runtime/proof required by Store::enroll_sandbox.
pub fn read_enrollment_command(path: &Path, expected_sha256: &str) -> Result<Envelope, LabError> {
    lab_core::validate_digest(expected_sha256).map_err(|_| refused())?;
    let raw = crate::worker_tls::private_read(path, MAX_COMMAND, true).map_err(|_| refused())?;
    if sagrada_lab::sha256(&raw) != expected_sha256 {
        return Err(refused());
    }
    let value = lab_core::decode_record_json(&raw).map_err(|_| refused())?;
    let command: Envelope = serde_json::from_value(value).map_err(|_| refused())?;
    lab_core::validate_envelope(&command).map_err(|_| refused())?;
    if command.command_type != "remote_sandbox.enroll" {
        return Err(refused());
    }
    lab_core::sandbox::validate(&command).map_err(|_| refused())?;
    Ok(command)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::{
        collections::BTreeMap,
        os::unix::fs::{symlink, PermissionsExt},
    };

    fn command() -> Envelope {
        Envelope {
            schema_version: 2,
            command_id: "generated-enrollment-command".into(),
            expected_head: None,
            preconditions: BTreeMap::new(),
            command_type: "remote_sandbox.enroll".into(),
            payload: json!({"recipe_sha256":"a".repeat(64)}),
        }
    }
    fn protected(path: &Path, raw: &[u8], mode: u32) {
        if path.exists() {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        std::fs::write(path, raw).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }
    fn raw() -> Vec<u8> {
        serde_json::to_vec(&command()).unwrap()
    }
    fn expect_refused(path: &Path, bytes: &[u8]) {
        let error = read_enrollment_command(path, &sagrada_lab::sha256(bytes)).unwrap_err();
        assert!(
            matches!(error, LabError::Invalid(ref s) if s == "Sandbox enrollment command unavailable or invalid")
        );
        assert!(!format!("{error:?}").contains("PRIVATE-GENERATED-CANARY"));
    }

    #[test]
    fn exact_generated_protected_envelope_reads_without_applying_authority() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().canonicalize().unwrap().join("enrollment-command.json");
        let bytes = raw();
        for mode in [0o400, 0o600] {
            protected(&path, &bytes, mode);
            let decoded = read_enrollment_command(&path, &sagrada_lab::sha256(&bytes)).unwrap();
            assert_eq!(
                lab_core::request_hash(&decoded).unwrap(),
                lab_core::request_hash(&command()).unwrap()
            );
            assert_eq!(decoded.command_type, "remote_sandbox.enroll");
            // There is no Store, issuer proof, deployment or effect in this test.
            assert!(decoded.preconditions.is_empty());
        }
    }

    #[test]
    fn absent_wrong_or_noncanonical_hash_never_selects_a_file_by_default() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("generated.json");
        let bytes = raw();
        protected(&path, &bytes, 0o600);
        for hash in [
            String::new(),
            "0".repeat(64),
            "A".repeat(64),
            "a".repeat(63),
        ] {
            assert!(read_enrollment_command(&path, &hash).is_err());
        }
        assert!(
            read_enrollment_command(&t.path().join("missing"), &sagrada_lab::sha256(&bytes))
                .is_err()
        );
    }

    #[test]
    fn another_command_unknown_fields_and_untyped_payloads_are_closed() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("generated.json");
        let mut other = command();
        other.command_type = "session.create".into();
        other.payload = json!({"session_id":"generated"});
        let mut documents = vec![serde_json::to_vec(&other).unwrap()];
        let mut extra = serde_json::to_value(command()).unwrap();
        extra["issuer_authenticated"] = json!(true);
        documents.push(serde_json::to_vec(&extra).unwrap());
        for payload in [
            json!({"recipe_sha256":true}),
            json!({"recipe_sha256":"not-a-digest"}),
            json!({"recipe_sha256":"a".repeat(64),"authority":"PRIVATE-GENERATED-CANARY"}),
            json!({}),
        ] {
            let mut c = command();
            c.payload = payload;
            documents.push(serde_json::to_vec(&c).unwrap());
        }
        for bytes in documents {
            protected(&path, &bytes, 0o600);
            expect_refused(&path, &bytes);
        }
    }

    #[test]
    fn duplicate_json_keys_and_malformed_originals_refuse_even_with_matching_raw_hash() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("generated.json");
        let duplicate = b"{\"schema_version\":2,\"command_id\":\"first\",\"command_id\":\"PRIVATE-GENERATED-CANARY\",\"preconditions\":{},\"type\":\"remote_sandbox.enroll\",\"payload\":{\"recipe_sha256\":\"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\"}}";
        for bytes in [
            duplicate.as_slice(),
            b"{",
            b"[]",
            b"\xff",
            b"{\"private\":NaN}",
        ] {
            protected(&path, bytes, 0o600);
            expect_refused(&path, bytes);
        }
    }

    #[test]
    fn symlink_hardlink_open_permissions_and_byte_bounds_refuse() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().join("generated.json");
        let bytes = raw();
        protected(&path, &bytes, 0o600);
        let link = t.path().join("linked.json");
        symlink(&path, &link).unwrap();
        expect_refused(&link, &bytes);
        let hard = t.path().join("hard.json");
        std::fs::hard_link(&path, &hard).unwrap();
        expect_refused(&path, &bytes);
        std::fs::remove_file(&hard).unwrap();
        for mode in [0o644, 0o640, 0o666] {
            protected(&path, &bytes, mode);
            expect_refused(&path, &bytes);
        }
        protected(&path, &[], 0o600);
        expect_refused(&path, &[]);
        let excessive = vec![b'x'; MAX_COMMAND + 1];
        protected(&path, &excessive, 0o600);
        expect_refused(&path, &excessive);
    }

    #[test]
    fn file_bytes_are_not_rewritten_or_canonicalized_by_the_reader() {
        let t = tempfile::tempdir().unwrap();
        let path = t.path().canonicalize().unwrap().join("generated.json");
        let bytes = serde_json::to_vec_pretty(&command()).unwrap();
        protected(&path, &bytes, 0o600);
        let _ = read_enrollment_command(&path, &sagrada_lab::sha256(&bytes)).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), bytes);
        assert!(read_enrollment_command(
            Path::new("relative-command.json"),
            &sagrada_lab::sha256(&bytes)
        )
        .is_err());
    }
}
