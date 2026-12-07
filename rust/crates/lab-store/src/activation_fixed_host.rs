//! Historical selection of the fixed host and image. The retained readback
//! belongs to an existing origin. This module has no live observer or mint.
use super::*;

pub(super) const LIVE_UNAVAILABLE: &str =
    "fixed Tiny activation requires an independent current supervisor and resource observation";
const PREFIX: &str = "/opt/onesesh-tiny-stdio";
const PYTHON: &str = "/usr/local/bin/python3.12";

pub(super) fn protected_paths() -> Vec<PathBuf> {
    // Host paths only. Image /tmp, executable and package paths do not
    // identify host filesystem objects or the sender's separate journal.
    [
        "/etc/onesesh-tiny-host-v1.json",
        "/run/onesesh-tiny-host-v1.sock",
        "/var/lib/onesesh-tiny-host-v1",
        "/usr/bin/docker",
        "/run/docker.sock",
    ]
    .into_iter()
    .map(PathBuf::from)
    .collect()
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope {
    schema_version: u32,
    profile: String,
    supervisor_source_sha256: String,
    stdio_source_sha256: String,
    worker_launcher_sha256: String,
    image_readback_sha256: String,
    oci_config_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Supervisor {
    schema_version: u32,
    profile: String,
    peer_uid: u32,
    image_id: String,
    adapter_release_sha256: String,
    docker_client_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Readback {
    schema_version: u32,
    profile: String,
    image_id: String,
    installed_files: BTreeMap<String, String>,
}

pub(super) fn replay(
    sender: &tiny_release::FixedSenderConfig,
    daemon_uid: u32,
    archives: &ArchiveStore,
    refs: &BTreeMap<String, core::PrivateRef>,
) -> Result<(), LabError> {
    let object = |name: &str, expected: &str, max: u64| -> Result<Vec<u8>, LabError> {
        lab_core::validate_digest(expected)?;
        need(
            refs.get(name)
                .is_some_and(|r| r.sha256 == expected && r.size_bytes > 0 && r.size_bytes <= max),
            "retained fixed host evidence differs or exceeds bound",
        )?;
        retained(archives, refs, name)
    };
    let bundle: Envelope = parse(&object(
        "fixed_host_target_v2",
        sender
            .target_evidence_sha256
            .as_deref()
            .ok_or_else(|| invalid("fixed target evidence missing"))?,
        4096,
    )?)?;
    need(
        bundle.schema_version == 2 && bundle.profile == "fixed_host_tiny_target_archive_v2",
        "unsupported retained fixed host evidence",
    )?;
    let supervisor: Supervisor = parse(&object(
        "fixed_host_config",
        &sender.supervisor_sha256,
        4096,
    )?)?;
    need(
        supervisor.schema_version == 1
            && supervisor.profile == "fixed_tiny_host_supervisor_v1"
            && daemon_uid > 0
            && daemon_uid < u32::MAX
            && supervisor.peer_uid == daemon_uid
            && supervisor.adapter_release_sha256 == sender.release.release_sha256
            && sender.release.executable == PYTHON,
        "retained fixed supervisor differs",
    )?;
    lab_core::validate_digest(&supervisor.docker_client_sha256)?;
    for (name, digest) in [
        (
            "fixed_host_supervisor_source",
            &bundle.supervisor_source_sha256,
        ),
        ("fixed_host_stdio_source", &bundle.stdio_source_sha256),
        ("fixed_host_worker_launcher", &bundle.worker_launcher_sha256),
    ] {
        object(name, digest, 1024 * 1024)?;
    }
    // Engines expose either a config ID or a single-image manifest ID.
    // Both must resolve to the same exact raw config, never a tag or index.
    let digest = supervisor
        .image_id
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("fixed image ID differs"))?;
    let raw_config = object(
        "fixed_host_oci_config",
        &bundle.oci_config_sha256,
        1024 * 1024,
    )?;
    let image = lab_core::decode_record_json(&raw_config)?;
    let cfg = &image["config"];
    let empty_argv = cfg["Cmd"].is_null() || cfg["Cmd"] == json!([]);
    let no_volumes = cfg["Volumes"].is_null() || cfg["Volumes"] == json!({});
    need(
        image["os"] == "linux"
            && image["architecture"] == "amd64"
            && image["rootfs"]["type"] == "layers"
            && cfg["User"] == "10001:10001"
            && cfg["WorkingDir"] == PREFIX
            && cfg["Entrypoint"] == json!([PYTHON, "-I", "-B", format!("{PREFIX}/worker.py")])
            && empty_argv
            && no_volumes,
        "retained fixed worker image configuration differs",
    )?;
    let layers = image["rootfs"]["diff_ids"]
        .as_array()
        .ok_or_else(|| invalid("fixed image layers missing"))?;
    need(
        !layers.is_empty() && layers.len() <= 128,
        "fixed image layers missing",
    )?;
    for layer in layers {
        lab_core::validate_digest(
            layer
                .as_str()
                .and_then(|s| s.strip_prefix("sha256:"))
                .ok_or_else(|| invalid("fixed image layer identity differs"))?,
        )?;
    }
    if digest != bundle.oci_config_sha256 {
        let m =
            lab_core::decode_record_json(&object("fixed_host_oci_manifest", digest, 1024 * 1024)?)?;
        let listed = m["layers"]
            .as_array()
            .ok_or_else(|| invalid("fixed image manifest layers absent"))?;
        need(
            m["schemaVersion"] == 2
                && m["mediaType"] == "application/vnd.oci.image.manifest.v1+json"
                && m["config"]["mediaType"] == "application/vnd.oci.image.config.v1+json"
                && m["config"]["digest"] == format!("sha256:{}", bundle.oci_config_sha256)
                && m["config"]["size"].as_u64() == Some(raw_config.len() as u64)
                && listed.len() == layers.len(),
            "retained fixed image manifest differs",
        )?;
        for layer in listed {
            need(
                matches!(
                    layer["mediaType"].as_str(),
                    Some(
                        "application/vnd.oci.image.layer.v1.tar"
                            | "application/vnd.oci.image.layer.v1.tar+gzip"
                            | "application/vnd.oci.image.layer.v1.tar+zstd"
                    )
                ) && layer["size"].as_u64().is_some_and(|n| n > 0),
                "retained fixed image manifest layer differs",
            )?;
            lab_core::validate_digest(
                layer["digest"]
                    .as_str()
                    .and_then(|s| s.strip_prefix("sha256:"))
                    .ok_or_else(|| invalid("fixed manifest layer digest missing"))?,
            )?;
        }
    } else {
        need(
            !refs.contains_key("fixed_host_oci_manifest"),
            "unselected fixed image manifest",
        )?;
    }
    let readback: Readback = parse(&object(
        "fixed_host_image_readback",
        &bundle.image_readback_sha256,
        16 * 1024,
    )?)?;
    let mut expected: BTreeMap<_, _> = sender
        .release
        .source_sha256
        .iter()
        .map(|(name, digest)| (format!("{PREFIX}/research_lab/{name}"), digest.clone()))
        .collect();
    expected.insert(PYTHON.into(), sender.release.interpreter_sha256.clone());
    expected.insert(
        format!("{PREFIX}/research_lab/rust_tiny_stdio_v1.py"),
        bundle.stdio_source_sha256,
    );
    expected.insert(format!("{PREFIX}/worker.py"), bundle.worker_launcher_sha256);
    need(
        readback.schema_version == 1
            && readback.profile == "fixed_tiny_image_files_v1"
            && readback.image_id == supervisor.image_id
            && readback.installed_files == expected,
        "retained fixed image files differ",
    )
}
