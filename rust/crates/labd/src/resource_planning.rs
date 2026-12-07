//! Protected-input offline package preparation. No model/tool execution.
use lab_core::LabError;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};
pub const MODE: &str = "prepare-staged-resource-package-v1";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema_version: u32,
    profile: String,
    response: Pin,
    client: Pin,
    configuration: Pin,
    window: Pin,
    sender: Pin,
    enrollment: Pin,
}
fn bad() -> LabError {
    LabError::Invalid("staged resource planning selection refused".into())
}
fn read(p: &Pin, max: usize) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&p.sha256)?;
    let raw = crate::worker_tls::private_read(&p.path, max, false).map_err(|_| bad())?;
    if sagrada_lab::sha256(&raw) != p.sha256 {
        return Err(bad());
    }
    Ok(raw)
}
pub fn run(fields: &BTreeMap<String, String>) -> Result<serde_json::Value, LabError> {
    crate::archive_maintenance::validate_selection(MODE, fields)?;
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        return Err(bad());
    }
    let raw = read(
        &Pin {
            path: fields["--plan-file"].clone().into(),
            sha256: fields["--plan-sha256"].clone(),
        },
        65536,
    )?;
    let p: Plan = serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(|_| bad())?;
    if p.schema_version != 1 || p.profile != "staged_resource_package_planning_inputs_v1" {
        return Err(bad());
    }
    let response = read(&p.response, 1024 * 1024)?;
    let client = read(&p.client, 131072)?;
    let config = read(&p.configuration, 131072)?;
    let window = read(&p.window, 32768)?;
    let sender = read(&p.sender, 131072)?;
    let enrollment = read(&p.enrollment, 131072)?;
    let mut store = lab_store::Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    let mut expected = store.info()?;
    expected.head = fields["--expected-head"].clone();
    expected.sequence = fields["--expected-sequence"].parse().map_err(|_| bad())?;
    store.stage_staged_resource_package_plan(
        &expected,
        &response,
        &client,
        &config,
        &window,
        &sender,
        &enrollment,
    )
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resource_planning_input_shape_is_closed() {
        for raw in [
            b"{}".as_slice(),
            b"[]",
            br#"{"schema_version":1,"schema_version":1}"#,
        ] {
            assert!(lab_core::decode_record_json(raw)
                .and_then(|v| serde_json::from_value::<Plan>(v).map_err(|_| bad()))
                .is_err());
        }
    }
}
pub const POLICY_MODE: &str = "prepare-staged-policy-v1";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyPlan {
    schema_version: u32,
    profile: String,
    policy: Pin,
    configuration: Pin,
    command: Pin,
}
pub fn run_policy(fields: &BTreeMap<String, String>) -> Result<serde_json::Value, LabError> {
    crate::archive_maintenance::validate_selection(POLICY_MODE, fields)?;
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        return Err(bad());
    }
    let raw = read(
        &Pin {
            path: fields["--plan-file"].clone().into(),
            sha256: fields["--plan-sha256"].clone(),
        },
        65536,
    )?;
    let p: PolicyPlan =
        serde_json::from_value(lab_core::decode_record_json(&raw)?).map_err(|_| bad())?;
    if p.schema_version != 1 || p.profile != "staged_policy_preparation_inputs_v1" {
        return Err(bad());
    }
    let policy = read(&p.policy, 131072)?;
    let config = read(&p.configuration, 131072)?;
    let command = lab_core::decode_envelope(&read(&p.command, 131072)?)?;
    let mut store = lab_store::Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    let mut expected = store.info()?;
    expected.head = fields["--expected-head"].clone();
    expected.sequence = fields["--expected-sequence"].parse().map_err(|_| bad())?;
    store.stage_staged_policy_plan(&expected, &command, &policy, &config)
}

pub const POLICY_ALLOWANCE_MODE: &str = "stage-operating-policy-allowance-v1";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyAllowancePlan {
    schema_version: u32,
    policy: Pin,
    allowance: Pin,
}

pub fn run_policy_allowance(fields: &BTreeMap<String, String>) -> Result<serde_json::Value, LabError> {
    crate::archive_maintenance::validate_selection(POLICY_ALLOWANCE_MODE, fields)?;
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"].iter()
        .any(|key| std::env::var_os(key).is_some())
    {
        return Err(bad());
    }
    let plan = read(&Pin {
        path: fields["--plan-file"].clone().into(),
        sha256: fields["--plan-sha256"].clone(),
    }, 65536)?;
    let plan: PolicyAllowancePlan =
        serde_json::from_value(lab_core::decode_record_json(&plan)?).map_err(|_| bad())?;
    if plan.schema_version != 1 {
        return Err(bad());
    }
    let policy = read(&plan.policy, 65536)?;
    let document = serde_json::from_value(lab_core::decode_record_json(&policy)?)
        .map_err(|_| bad())?;
    let allowance = read(&plan.allowance, 65536)?;
    let store = lab_store::Store::open(Path::new(&fields["--db"]), &fields["--generation"])?;
    let mut expected = store.info()?;
    expected.head = fields["--expected-head"].clone();
    expected.sequence = fields["--expected-sequence"].parse().map_err(|_| bad())?;
    store.stage_policy_resource_allowance(&expected, &document, &allowance)
}

#[cfg(test)]
mod policy_tests {
    use super::*;
    #[test]
    fn policy_preparation_input_shape_is_closed() {
        for raw in [
            b"{}".as_slice(),
            b"[]",
            br#"{"schema_version":1,"schema_version":1}"#,
        ] {
            assert!(lab_core::decode_record_json(raw)
                .and_then(|v| serde_json::from_value::<PolicyPlan>(v).map_err(|_| bad()))
                .is_err());
        }
    }
}
