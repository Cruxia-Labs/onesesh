//! Physical custody for a reviewed, static five-stage sender release.
//! Claim, attempt, provider result and checkpoint hashes are derived after enrollment.
use super::*;
use crate::sandbox::olmo_probe::public_inspector::{Contract, GUEST_SHA, MARKER_INPUT_SHA};
use lab_core::olmo::{Campaign, Role, ROLES};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    schema: String,
    work_root: PathBuf,
    campaign: Campaign,
    interpreter: FilePin,
    source_root: PathBuf,
    source_sha256: BTreeMap<String, String>,
    rate_evidence: FilePin,
    worker_source_release: FilePin,
    #[serde(default, deserialize_with = "present_pin")]
    public_inspector_marker_input: Option<FilePin>,
    publication_ca: FilePin,
    senders: BTreeMap<Role, FilePin>,
}

fn present_pin<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<FilePin>, D::Error> {
    FilePin::deserialize(deserializer).map(Some)
}

pub(super) struct Originals {
    pub(super) bytes: BTreeMap<String, Vec<u8>>,
    pub(super) protected: Vec<PathBuf>,
}

pub(super) fn installed(pin: &FilePin, max: usize) -> Result<Vec<u8>, LabError> {
    for entry in pin.path.ancestors() {
        let meta = fs::symlink_metadata(entry).map_err(storage)?;
        need(
            !meta.file_type().is_symlink() && meta.uid() == 0 && meta.mode() & 0o022 == 0,
            "OLMo installed sender source must be root-owned and protected",
        )?;
    }
    regular(&pin.path, max, false)
}

pub(super) fn inspect(
    target: &TargetEnrollment,
    campaign: &Campaign,
    generation: &str,
    adapter: &[u8],
    mut open: impl FnMut(&str, &FilePin, usize) -> Result<Vec<u8>, LabError>,
) -> Result<Originals, LabError> {
    let source: Bundle = parse(adapter)?;
    let public = olmo_target_is_public(Some(&source.schema), source.public_inspector_marker_input.is_some())?;
    need(
        (public || campaign.workspace_readiness_sha256.is_none())
            && source.work_root == target.work_root.path
            && source.campaign == *campaign
            && source.senders.len() == ROLES.len()
            && source.worker_source_release.sha256 == lab_core::olmo::WORKER
            && source.source_root.is_absolute()
            && source.interpreter.path.is_absolute()
            && source.rate_evidence.sha256 == campaign.rate_evidence_sha256
            && (1..=128).contains(&source.source_sha256.len())
            && source.source_sha256.contains_key("olmo_probe_sender.py")
            && source.source_sha256.contains_key("olmo_probe_wire.py")
            && source
                .source_sha256
                .contains_key("rust_modal_sandbox_rpc_v1.py"),
        "OLMo target release differs",
    )?;
    campaign.validate()?;
    let mut result = Originals {
        bytes: BTreeMap::new(),
        protected: vec![
            source.interpreter.path.clone(),
            source.source_root.clone(),
            source.rate_evidence.path.clone(),
            source.worker_source_release.path.clone(),
            source.publication_ca.path.clone(),
        ],
    };
    let mut capture = |name: &str, pin: &FilePin, max: usize| -> Result<Vec<u8>, LabError> {
        lab_core::validate_digest(&pin.sha256)?;
        need(
            pin.path.is_absolute()
                && pin.path.components().all(|v| {
                    matches!(
                        v,
                        std::path::Component::Normal(_) | std::path::Component::RootDir
                    )
                }),
            "OLMo target file path differs",
        )?;
        let value = open(name, pin, max)?;
        need(
            !value.is_empty() && value.len() <= max && hash(&value) == pin.sha256,
            "OLMo target original differs",
        )?;
        result.bytes.insert(name.to_owned(), value.clone());
        Ok(value)
    };
    capture("olmo_interpreter", &source.interpreter, 32 * 1024 * 1024)?;
    capture(
        "olmo_worker_sources",
        &source.worker_source_release,
        256 * 1024,
    )?;
    capture("olmo_publication_ca", &source.publication_ca, 64 * 1024)?;
    let marker_input = if let Some(pin) = &source.public_inspector_marker_input {
        need(pin.sha256 == MARKER_INPUT_SHA, "Public inspector marker enrollment differs")?;
        result.protected.push(pin.path.clone());
        Some(capture("olmo_public_inspector_marker_input", pin, 8192)?)
    } else {
        None
    };
    let mut publication = std::collections::BTreeSet::new();
    let rates = capture("olmo_rate_evidence", &source.rate_evidence, MAX_CONTROL)?;
    let expected_rates = serde_json::json!({"schema":"olmo-reviewed-compute-rates/1",
        "reference_date":"2026-11-23","price_source":"https://modal.com/pricing",
        "gpu_nano_usd_per_second":{"A100-40GB":583000,"A100-80GB":694000,"H100":1097000,"L40S":542000},
        "gpu_multiplier":3,"sandbox_cpu_nano_usd_per_core_second":39420,"sandbox_ram_nano_usd_per_gib_second":6670});
    need(
        rates == lab_core::canonical_record_bytes(&expected_rates)?,
        "OLMo compute rate original differs from the reviewed rate snapshot",
    )?;
    for (name, sha) in &source.source_sha256 {
        let stem = name
            .strip_suffix(".py")
            .ok_or_else(|| invalid("OLMo source must be a Python module"))?;
        need(
            !stem.is_empty()
                && stem.len() <= 96
                && stem.bytes().all(|v| v.is_ascii_alphanumeric() || v == b'_'),
            "OLMo source name differs",
        )?;
        capture(
            &format!("olmo_source:{name}"),
            &FilePin {
                path: source.source_root.join(name),
                sha256: sha.clone(),
            },
            MAX_CONTROL,
        )?;
    }
    let mut accounts = BTreeSet::new();
    let mut resource_sets = BTreeSet::new();
    for role in ROLES {
        let stage = &campaign.stages[&role];
        let sender = &source
            .senders
            .get(&role)
            .ok_or_else(|| invalid("OLMo role sender missing"))?;
        need(
            sender.sha256 == stage.sender_release_sha256,
            "OLMo role sender release hash differs",
        )?;
        result.protected.push(sender.path.clone());
        let bytes = capture(
            &format!("olmo_sender:{}", role.label()),
            sender,
            MAX_CONTROL,
        )?;
        let value = lab_core::decode_record_json(&bytes)?;
        need(
            lab_core::canonical_record_bytes(&value)? == bytes,
            "OLMo role selection must use canonical bytes",
        )?;
        let keys: BTreeSet<_> = value
            .as_object()
            .ok_or_else(|| invalid("Invalid OLMo sender"))?
            .keys()
            .map(String::as_str)
            .collect();
        let mut expected: BTreeSet<_> = [
            "schema",
            "generation",
            "deployment",
            "deployment_sha256",
            "expected_workspace_id",
            "expected_workspace_name",
            "expected_client_reference_sha256",
            "sender_sources",
            "interpreter_path",
            "interpreter_sha256",
        ]
        .into_iter()
        .collect();
        let public_inspector = public && role == Role::Inspector;
        if public_inspector {
            expected.extend(["public_inspector_receipt", "public_inspector_marker_sha256s"]);
        }
        need(
            keys == expected,
            "Unexpected OLMo sender configuration field",
        )?;
        let d = &value["deployment"];
        let (request_schema, deployment_schema) = match role {
            Role::Inspector if public_inspector => (
                "olmo-gpu-probe-sender-release/2",
                "olmo-gpu-probe-deployment/1",
            ),
            Role::Inspector => (
                "olmo-gpu-probe-sender-release/1",
                "olmo-gpu-probe-deployment/1",
            ),
            Role::Parent => (
                "olmo-gpu-role-sender-release/1",
                "olmo-gpu-parent-deployment/1",
            ),
            _ => (
                "olmo-gpu-role-sender-release/1",
                "olmo-gpu-stage-deployment/1",
            ),
        };
        let account = value["expected_client_reference_sha256"]
            .as_str()
            .ok_or_else(|| invalid("OLMo client selection missing"))?;
        lab_core::validate_digest(account)?;
        let account_name = value["expected_workspace_name"]
            .as_str()
            .ok_or_else(|| invalid("OLMo workspace name missing"))?;
        lab_core::validate_id(account_name)?;
        accounts.insert((account.to_owned(), account_name.to_owned()));
        let sources: BTreeMap<String, String> =
            serde_json::from_value(value["sender_sources"].clone()).map_err(storage)?;
        if public_inspector {
            let contract = Contract::from_sender(&value, role)?
                .ok_or_else(|| invalid("Public inspector receipt selection missing"))?;
            contract.verify_marker_input(&value, marker_input.as_deref()
                .ok_or_else(|| invalid("Public inspector marker original missing"))?)?;
            need(sources.get("olmo_public_inspector_guest.py").map(String::as_str) == Some(GUEST_SHA)
                 && sources.contains_key("olmo_public_inspector.py")
                 && d["worker_release_sha256"] == lab_core::olmo::WORKER
                 && d["image_manifest_sha256"] == lab_core::olmo::WORKER_IMAGE,
                 "Public inspector runtime sources or image differ")?;
        }
        need(
            value["schema"] == request_schema
                && value["generation"] == generation
                && value["interpreter_sha256"] == source.interpreter.sha256
                && value["interpreter_path"].as_str() == source.interpreter.path.to_str()
                && value["expected_workspace_id"] == campaign.workspace_id
                && [
                    "__init__.py",
                    "backend_checkpoint_bytes.py",
                    "contracts.py",
                    "history.py",
                    "large_model_reference.py",
                    "modal_wire.py",
                    "native_checkpoint_catalog.py",
                    "native_checkpoint_frames.py",
                    "native_checkpoint_receiver.py",
                    "native_checkpoint_sandbox.py",
                    "native_checkpoint_service.py",
                    "native_checkpoint_worker.py",
                    "rust_modal_sandbox_rpc_v1.py",
                    "rust_modal_sandbox_sidecar_v1.py",
                    "rust_modal_sidecar_v1.py",
                    "modal_rpc.py",
                    "olmo_probe_sender.py",
                    "olmo_probe_wire.py",
                    "olmo_guest_identity.py",
                    "olmo_native_readback.py",
                    "olmo_parent_anchor.py",
                    "olmo_numerical_wire.py",
                    "olmo_numerical_guest.py",
                    "olmo_numerical_bootstrap.py",
                ]
                .iter()
                .all(|name| sources.contains_key(*name))
                && (!matches!(role, Role::ReadUpdate2 | Role::ReadUpdate3)
                    || sources.contains_key("olmo_reader_workspace.py"))
                && sources
                    .iter()
                    .all(|(k, h)| source.source_sha256.get(k) == Some(h))
                && value["deployment_sha256"] == stage.deployment_sha256
                && hash(&lab_core::canonical_record_bytes(d)?) == stage.deployment_sha256
                && d["schema"] == deployment_schema
                && d["workspace_id"] == campaign.workspace_id
                && d["volumes"]["assets"] == campaign.asset_volume_id
                && d["volumes"]["scratch"] == campaign.scratch_volume_id
                && d["volumes"]["publication"] == campaign.publication_volume_id
                && d["timeout_seconds"].as_u64() == Some(u64::from(stage.timeout_seconds))
                && d["reservation_nano_usd"].as_i64() == Some(stage.reservation_nano_usd.get())
                && d["cpu_milli"]
                    .as_u64()
                    .is_some_and(|n| (1..=64000).contains(&n))
                && d["memory_mib"]
                    .as_u64()
                    .is_some_and(|n| (1..=262144).contains(&n))
                && matches!(
                    d["gpu"].as_str(),
                    Some("L40S" | "A100-40GB" | "A100-80GB" | "H100")
                )
                && matches!(d["app_id"].as_str(),Some(id) if id.starts_with("ap-") && id.len()>3)
                && matches!(d["image_id"].as_str(),Some(id) if id.starts_with("im-") && id.len()>3),
            "OLMo role object, account, sources, resources or reservation differs",
        )?;
        resource_sets.insert((
            d["app_id"].as_str().unwrap_or_default().to_owned(),
            d["gpu"].as_str().unwrap_or_default().to_owned(),
            d["cpu_milli"].as_u64(),
            d["memory_mib"].as_u64(),
        ));
        if matches!(role, Role::Inspector | Role::Parent) {
            let original = d["image_manifest_sha256"]
                == "070b84711fedbd51a08bcc97cf328f0a98d8c9e79ad0068bd5e71cf5ac9d12ba"
                && d["worker_release_sha256"]
                    == "ec44bd92f11d856e38d2121883302c5931efe357195c1e979c270b85d58b38e7";
            let successor = d["image_manifest_sha256"] == campaign.worker_image_manifest_sha256
                && d["worker_release_sha256"] == campaign.worker_release_sha256;
            need(
                original || successor,
                "OLMo inspector or parent image/release was not qualified",
            )?;
        }
        let rate: u128 = match d["gpu"].as_str() {
            Some("L40S") => 542_000,
            Some("A100-40GB") => 583_000,
            Some("A100-80GB") => 694_000,
            Some("H100") => 1_097_000,
            _ => return Err(invalid("OLMo quote GPU differs")),
        };
        let milli_cpu = d["cpu_milli"].as_u64().unwrap_or_default();
        let ram = d["memory_mib"].as_u64().unwrap_or_default();
        need(
            milli_cpu >= 125 && ram >= 128,
            "OLMo resource requests fall below the enrolled pricing floor",
        )?;
        let denom = 1_024_000;
        let per_second = 3 * rate * denom
            + u128::from(milli_cpu) * 39_420 * 1024
            + u128::from(ram) * 6_670 * 1000;
        let maximum = (per_second * u128::from(stage.maximum_billable_seconds)).div_ceil(denom);
        need(
            stage.reservation_nano_usd.get() >= 0
                && (stage.reservation_nano_usd.get() as u128) >= maximum,
            "OLMo reservation does not cover the retained maximum billable time",
        )?;
        if matches!(role, Role::Writer | Role::ReadUpdate2 | Role::ReadUpdate3) {
            publication.insert(crate::sandbox::olmo_numerical::endpoint(d)?);
            need(
                d["publication_endpoint"]["ca_sha256"] == source.publication_ca.sha256
                    && publication.len() == 1,
                "All three OLMo roles require one identical TLS endpoint/route and CA original",
            )?;
        }
        match role {
            Role::Inspector => need(
                d["request_sha256"] == lab_core::olmo::PROBE,
                "OLMo inspector request differs",
            )?,
            Role::Parent => need(
                d["request_sha256"] == lab_core::olmo::PARENT,
                "OLMo parent request differs",
            )?,
            _ => need(
                d["role"] == role.label()
                    && d["worker_release_sha256"] == campaign.worker_release_sha256
                    && d["image_manifest_sha256"] == campaign.worker_image_manifest_sha256
                    && d["worker_uid"] == 10001
                    && d["worker_gid"] == 10001
                    && d["no_new_privileges"] == true
                    && d["runtime"] == "gvisor"
                    && d["requires_independent_readback"] == true,
                "OLMo numerical stage release, guest identity or readback differs",
            )?,
        }
    }
    need(
        accounts.len() == 1 && resource_sets.len() == 1,
        "OLMo role account, app or selected GPU/CPU/RAM resource differs",
    )?;
    Ok(result)
}
