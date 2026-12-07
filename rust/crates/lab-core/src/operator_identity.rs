//! Operator identity constants and SHA-256 historical replay pins.
//!
//! Pure `lab-core` never embeds real operator names or live workspace/app literals.
//! Historical replay (`sequence <= 1592`) verifies SHA-256 digests, while clean-room
//! synthetic tests and new operator enrollments use configured or fixture identities.

use sha2::{Digest, Sha256};

pub const FIXTURE_PROFILE: &str = "fixture-profile";
pub const FIXTURE_WORKSPACE: &str = "ac-fixture000000000000000";
pub const FIXTURE_APP: &str = "ap-fixture000000000000000";

pub const HISTORICAL_PROFILE_SHA256: &str =
    "947102d923f1a18fd972d7de6f04be74f359cf441dbd4ca2e8252cb39ba76c0d";
pub const HISTORICAL_WORKSPACE_SHA256: &str =
    "1cfc6fc14f3c9d3096b3fb9eae6bb3ed6781c4c4fdf7c7c5f98aa11f53c277b7";
pub const HISTORICAL_APP_SHA256: &str =
    "f2e89aaa85b2bea6bc3d578f55192d222a864266599c50380d02ce2ca9d15ca5";

pub fn sha256_str(value: &str) -> String {
    format!("{:x}", Sha256::digest(value.as_bytes()))
}

pub fn is_valid_prefixed_modal_id(value: &str, prefix: &str) -> bool {
    value
        .strip_prefix(prefix)
        .is_some_and(|rest| rest.len() == 22 && rest.bytes().all(|b| b.is_ascii_alphanumeric()))
}

pub fn is_valid_profile_name(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 120
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

pub fn matches_historical_or_fixture_profile(value: &str) -> bool {
    value == FIXTURE_PROFILE || sha256_str(value) == HISTORICAL_PROFILE_SHA256
}

pub fn matches_historical_or_fixture_workspace(value: &str) -> bool {
    value == FIXTURE_WORKSPACE || sha256_str(value) == HISTORICAL_WORKSPACE_SHA256
}

pub fn matches_historical_or_fixture_app(value: &str) -> bool {
    value == FIXTURE_APP || sha256_str(value) == HISTORICAL_APP_SHA256
}
