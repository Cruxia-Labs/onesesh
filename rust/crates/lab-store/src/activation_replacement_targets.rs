//! Target separation for the supervised replacement OLMo service.
//! The same pure check consumes current or retained mountinfo. The caller
//! verifies the selected EBS serial and obtains live directory identities.
use crate::activation::{DirectoryIdentity, TargetEnrollment};
use crate::activation_targets::{mounts, normalized, Mount};
use lab_core::{validate_digest, LabError};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

pub(crate) const PROFILE: &str = "replacement_olmo_target_layout_v2";
pub(crate) const READONLY_CAPTURE_PROFILE: &str = "replacement_olmo_readonly_capture_v3";
const PUBLIC_INSPECTOR_PROFILE: &str = "replacement_olmo_public_inspector_v4";
pub(crate) const STATE_SOURCE: &str = "/rust-authority-2881/state";
const CAPTURE_SOURCE: &str = "/rust-authority-2881/control/activation-capture-2889";
const CAPTURE: &str = "/olmo/capture";
// The preserved custody receipt (2889) identifies this directory on the original ext4 volume.
const PRESERVED_CAPTURE_INODE: u64 = 262214;
const DATA_MOUNT: &str = "/mnt/1sesh-recovery-working";
const STATE: &str = "/state";
const WORK: &str = "/olmo/work";
const SCIENCE: &str = "/etc/research-lab/olmo-science";
const TLS: &str = "/etc/1sesh/olmo-report-tls-v1";
const SDK: &str = "/opt/research-lab-olmo-senders/feca8603d4599921d4ab5f9f4237ee41993a6bab49a3c3681f38b8beaed9dd66";
const MARKER_FILE: &str = "public-inspector-marker.json";

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    pub schema_version: u32,
    pub profile: String,
    pub window: String,
    pub sender_selection_sha256: String,
    pub ebs_serial: String,
    pub state: DirectoryIdentity,
    pub system_device: u64,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "capture_if_present")]
    pub capture: Option<DirectoryIdentity>,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "source_map_if_present")]
    pub sdk_source_map_sha256: Option<String>,
}

fn source_map_if_present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<String>, D::Error> {
    String::deserialize(deserializer).map(Some)
}

fn capture_if_present<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<DirectoryIdentity>, D::Error> {
    DirectoryIdentity::deserialize(deserializer).map(Some)
}

fn need(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(message.into()))
    }
}

fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}

fn device(row: &Mount) -> u64 {
    let (major, minor) = (u64::from(row.major), u64::from(row.minor));
    (minor & 0xff) | ((major & 0xfff) << 8) | ((minor & !0xff) << 12) | ((major & !0xfff) << 32)
}

struct Binding {
    source: PathBuf, // Absolute path within that filesystem.
    destination: PathBuf,
    device: u64,
    writable: bool,
}

impl Layout {
    pub(crate) fn is_preserved_capture(&self) -> bool {
        (self.schema_version == 3 && self.profile == READONLY_CAPTURE_PROFILE) || self.public_inspector()
    }

    fn public_inspector(&self) -> bool {
        self.schema_version == 4 && self.profile == PUBLIC_INSPECTOR_PROFILE
    }

    pub(crate) fn check_campaign(&self, bound_workspace: bool, adapter: &[u8]) -> Result<(), LabError> {
        self.validate()?;
        need(self.public_inspector() == bound_workspace, "campaign and replacement mount profile differ")?;
        if let Some(pin) = &self.sdk_source_map_sha256 {
            let config = lab_core::decode_record_json(adapter)?;
            let sources = config.get("source_sha256").filter(|v| v.is_object())
                .ok_or_else(|| LabError::Invalid("SDK source inventory missing".into()))?;
            let actual = sagrada_lab::sha256(&lab_core::canonical_record_bytes(sources)?);
            need(&actual == pin && config["schema"] == "olmo-three-update-target/2",
                 "target SDK differs from its enrolled filesystem path")?;
        }
        Ok(())
    }

    fn sdk(&self) -> PathBuf {
        match &self.sdk_source_map_sha256 {
            Some(pin) => Path::new("/opt/research-lab-olmo-senders").join(pin),
            None => PathBuf::from(SDK),
        }
    }

    pub(crate) fn require_preserved_capture(&self) -> Result<&DirectoryIdentity, LabError> {
        self.validate()?;
        self.capture.as_ref().ok_or_else(|| {
            LabError::Invalid("replacement requires the enrolled read-only capture".into())
        })
    }

    pub(crate) fn verify_observed_capture(
        &self, observed: Option<&DirectoryIdentity>,
    ) -> Result<(), LabError> {
        self.validate()?;
        need(
            self.capture.as_ref() == observed,
            "replacement capture directory observation differs from the enrolled layout",
        )
    }

    pub(crate) fn validate(&self) -> Result<(), LabError> {
        validate_digest(&self.window)?;
        validate_digest(&self.sender_selection_sha256)?;
        need(self.public_inspector() == self.sdk_source_map_sha256.is_some(),
             "public inspector layout requires its own SDK source inventory")?;
        if let Some(pin) = &self.sdk_source_map_sha256 {
            validate_digest(pin)?;
            need(self.sdk() != Path::new(SDK), "public inspector cannot select the legacy SDK")?;
        }
        normalized(&self.state.path)?;
        need(
            ((self.schema_version == 2 && self.profile == PROFILE && self.capture.is_none())
                || (self.is_preserved_capture() && self.capture.as_ref().is_some_and(|capture| {
                    capture.path == Path::new(CAPTURE)
                        && capture.device == self.state.device
                        && capture.inode == PRESERVED_CAPTURE_INODE
                        && capture.inode != self.state.inode
                })))
                && self.ebs_serial.strip_prefix("vol").is_some_and(|id| {
                    id.len() == 17
                        && id
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                && self.state.path == Path::new(STATE)
                && self.state.device > 0
                && self.state.inode > 0
                && self.system_device > 0
                && self.state.device != self.system_device,
            "invalid replacement OLMo target layout",
        )
    }

    /// These are the original Store filenames for the enrolled /state/lab.sqlite3.
    pub(crate) fn owns_store(&self, roots: &[&Path]) -> Result<(), LabError> {
        self.validate()?;
        for root in roots {
            normalized(root)?;
        }
        let expected = [
            "/state/lab.sqlite3.artifacts",
            "/state/lab.sqlite3.provider-private",
            "/state/lab.sqlite3.legacy-private",
        ]
        .map(Path::new);
        need(
            roots.len() == expected.len() && expected.iter().all(|path| roots.contains(path)),
            "replacement authority has different canonical artifact roots",
        )
    }

    fn public(&self) -> PathBuf {
        Path::new("/etc/1sesh/olmo-campaign").join(&self.window)
    }
    fn private(&self) -> PathBuf {
        Path::new("/olmo-campaign-runtime").join(&self.window)
    }
    fn release(&self) -> PathBuf {
        Path::new("/etc/research-lab/olmo-senders/releases").join(&self.sender_selection_sha256)
    }

    /// Only the named aliases may expose the data volume. Both service phases
    /// use the same scientific sources. Their unrelated OS mounts may differ.
    fn bindings(&self) -> Vec<Binding> {
        let campaign = self.public();
        let private = self.private();
        let science = Path::new(SCIENCE);
        let mut rows = Vec::new();
        let mut add = |source: PathBuf, destination: PathBuf, device, writable| {
            rows.push(Binding {
                source,
                destination,
                device,
                writable,
            });
        };
        let data = self.state.device;
        add(
            STATE_SOURCE.into(),
            STATE.into(),
            data,
            true,
        );
        for name in ["work", "verifier-work"] {
            add(
                private.join(name),
                Path::new("/olmo").join(name),
                data,
                true,
            );
        }
        if self.is_preserved_capture() {
            add(CAPTURE_SOURCE.into(), CAPTURE.into(), data, false);
        } else {
            add(private.join("capture"), CAPTURE.into(), data, true);
        }
        for name in ["controls", "owner-bearer"] {
            add(private.join(name), campaign.join(name), data, false);
        }
        for name in ["target.json", "enrollment.json"] {
            add(
                private.join("controls").join(name),
                science.join(name),
                data,
                false,
            );
        }
        if self.public_inspector() {
            add(private.join("controls").join(MARKER_FILE), science.join(MARKER_FILE), data, false);
        }
        let system = self.system_device;
        let sdk = self.sdk();
        for path in [
            sdk.join("bin/python3.12"),
            sdk.join("lib/python3.12/site-packages/research_lab"),
            self.release(),
            PathBuf::from(TLS),
            campaign.join("inputs"),
        ] {
            add(path.clone(), path, system, false);
        }
        for name in ["rates.json", "worker-release.json"] {
            add(
                campaign.join("inputs").join(name),
                science.join(name),
                system,
                false,
            );
        }
        add(
            Path::new(TLS).join("ca.pem"),
            science.join("report-ca.pem"),
            system,
            false,
        );
        rows
    }

    pub(crate) fn qualify(
        &self,
        state: &DirectoryIdentity,
        target: &TargetEnrollment,
        actual_work: &DirectoryIdentity,
        protected: &[PathBuf],
        raw_mounts: &[u8],
    ) -> Result<(), LabError> {
        self.validate()?;
        normalized(&state.path)?;
        normalized(&target.adapter_config.path)?;
        normalized(&target.work_root.path)?;
        normalized(&actual_work.path)?;
        need(
            state == &self.state
                && target.capability_id == "olmo-three-updates"
                && target.adapter_config.path == Path::new(SCIENCE).join("target.json")
                && &target.work_root == actual_work
                && actual_work.path == Path::new(WORK)
                && actual_work.device == state.device
                && actual_work.inode > 0
                && !self.capture.as_ref().is_some_and(|capture| capture.inode == actual_work.inode)
                && actual_work.inode != state.inode,
            "replacement scientific target or state identity differs",
        )?;
        let bindings = self.bindings();
        let observed = mounts(raw_mounts)?;
        for b in &bindings {
            let mut exact = observed.iter().filter(|m| m.path == b.destination);
            let row = exact
                .next()
                .ok_or_else(|| LabError::Invalid("missing replacement target mount".into()))?;
            let (required, forbidden) = if b.writable {
                ("rw", "ro")
            } else {
                ("ro", "rw")
            };
            need(
                exact.next().is_none()
                    && device(row) == b.device
                    && row.filesystem == "ext4"
                    && row.root == b.source
                    && row.options.contains(required)
                    && !row.options.contains(forbidden)
                    && (b.device != state.device
                        || ["nodev", "nosuid", "noexec"]
                            .iter()
                            .all(|o| row.options.contains(*o)))
                    && !observed
                        .iter()
                        .any(|m| m.path != b.destination && m.path.starts_with(&b.destination)),
                "replacement target mount source, visibility or restrictions differ",
            )?;
        }
        for row in &observed {
            let dev = device(row);
            let selected = bindings
                .iter()
                .any(|b| b.device == dev && b.destination == row.path);
            if dev == state.device {
                need(selected, "unexpected alias of the replacement data volume")?;
            } else if dev == self.system_device
                && bindings
                    .iter()
                    .any(|b| b.device == dev && overlaps(&row.root, &b.source))
            {
                need(
                    selected,
                    "unexpected alias of a selected operating-system source",
                )?;
            }
        }

        // The original scientific inspector supplies the five sender paths,
        // source root and other pins. Require that the paths it loaded use
        // the exact release and system/volume mappings checked above.
        let mut required: BTreeSet<PathBuf> = [
            "/olmo/verifier-work",
            "/olmo/capture",
            "/etc/research-lab/olmo-science/target.json",
            "/etc/research-lab/olmo-science/rates.json",
            "/etc/research-lab/olmo-science/worker-release.json",
            "/etc/research-lab/olmo-science/report-ca.pem",
        ]
        .into_iter()
        .map(PathBuf::from)
        .collect();
        let sdk = self.sdk();
        required.insert(sdk.join("bin/python3.12"));
        required.insert(sdk.join("lib/python3.12/site-packages/research_lab"));
        if self.public_inspector() {
            required.insert(Path::new(SCIENCE).join(MARKER_FILE));
        }
        for role in lab_core::olmo::ROLES {
            required.insert(self.release().join(format!("{}.json", role.label())));
        }
        let scratch = self.private().join("work");
        let host_scratch =
            Path::new(DATA_MOUNT).join(scratch.strip_prefix("/").expect("fixed absolute scratch"));
        for path in protected {
            normalized(path)?;
            required.remove(path);
            need(
                !overlaps(path, &actual_work.path),
                "scientific target overlaps a protected service path",
            )?;
            need(
                !overlaps(path, &host_scratch),
                "scientific target overlaps a protected host path",
            )?;
            for b in bindings.iter().filter(|b| b.device == state.device) {
                if let Ok(relative) = path.strip_prefix(&b.destination) {
                    need(
                        !overlaps(&b.source.join(relative), &scratch),
                        "scientific target overlaps protected data",
                    )?;
                }
            }
        }
        need(
            required.is_empty(),
            "missing enrolled scientific source or protected verifier directory",
        )
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::activation::FilePin;

    struct Example {
        layout: Layout,
        target: TargetEnrollment,
        paths: Vec<PathBuf>,
        mounts: String,
    }

    pub(crate) fn qualified_example() -> (Layout, TargetEnrollment, Vec<PathBuf>, String) {
        let e = Example::new();
        (e.layout, e.target, e.paths, e.mounts)
    }

    pub(crate) fn qualified_preserved_capture_example() -> (Layout, TargetEnrollment, Vec<PathBuf>, String) {
        let e = Example::with_preserved_capture();
        (e.layout, e.target, e.paths, e.mounts)
    }

    impl Example {
        fn new() -> Self {
            let window = "a".repeat(64);
            let selection = "b".repeat(64);
            let ctrl = format!("/etc/1sesh/olmo-campaign/{window}");
            let private = format!("/olmo-campaign-runtime/{window}");
            let release = format!("/etc/research-lab/olmo-senders/releases/{selection}");
            let interpreter = format!("{SDK}/bin/python3.12");
            let sources = format!("{SDK}/lib/python3.12/site-packages/research_lab");
            let layout = Layout {
                schema_version: 2,
                profile: PROFILE.into(),
                window,
                sender_selection_sha256: selection,
                ebs_serial: "vol1234567890abcdef0".into(),
                state: DirectoryIdentity {
                    path: STATE.into(),
                    device: 66305,
                    inode: 19,
                },
                system_device: 66304,
                capture: None,
                sdk_source_map_sha256: None,
            };
            let target = TargetEnrollment {
                capability_id: "olmo-three-updates".into(),
                work_root: DirectoryIdentity {
                    path: WORK.into(),
                    device: 66305,
                    inode: 90,
                },
                adapter_config: FilePin {
                    path: format!("{SCIENCE}/target.json").into(),
                    sha256: "d".repeat(64),
                },
            };
            // Model the two separate ext4 filesystems with independent bind roots,
            // including the legitimate duplicate aliases for a few exact inputs.
            let mut mounts =
                String::from("1 0 259:0 /var/lib/1sesh/recovery-root / ro - ext4 /dev/os rw\n");
            let mut id = 2;
            let mut add = |dev: &str, src: &str, dest: &str, opts: &str| {
                mounts.push_str(&format!(
                    "{id} 1 {dev} {src} {dest} {opts} - ext4 /dev/test rw\n"
                ));
                id += 1;
            };
            for (src, dst) in [
                ("/rust-authority-2881/state".into(), STATE),
                (format!("{private}/work"), WORK),
                (format!("{private}/capture"), "/olmo/capture"),
                (format!("{private}/verifier-work"), "/olmo/verifier-work"),
            ] {
                add("259:1", &src, dst, "rw,nosuid,nodev,noexec");
            }
            for (src, dst) in [
                ("controls", format!("{ctrl}/controls")),
                ("owner-bearer", format!("{ctrl}/owner-bearer")),
                ("controls/target.json", format!("{SCIENCE}/target.json")),
                (
                    "controls/enrollment.json",
                    format!("{SCIENCE}/enrollment.json"),
                ),
            ] {
                add(
                    "259:1",
                    &format!("{private}/{src}"),
                    &dst,
                    "ro,nosuid,nodev,noexec",
                );
            }
            for path in [
                &interpreter,
                &sources,
                &release,
                &TLS.to_string(),
                &format!("{ctrl}/inputs"),
            ] {
                add("259:0", path, path, "ro,relatime");
            }
            for name in ["rates.json", "worker-release.json"] {
                add(
                    "259:0",
                    &format!("{ctrl}/inputs/{name}"),
                    &format!("{SCIENCE}/{name}"),
                    "ro",
                );
            }
            add(
                "259:0",
                &format!("{TLS}/ca.pem"),
                &format!("{SCIENCE}/report-ca.pem"),
                "ro",
            );
            let mut paths: Vec<PathBuf> = [
                interpreter,
                sources,
                format!("{SCIENCE}/rates.json"),
                format!("{SCIENCE}/target.json"),
                format!("{SCIENCE}/worker-release.json"),
                format!("{SCIENCE}/report-ca.pem"),
                "/olmo/verifier-work".into(),
                "/olmo/capture".into(),
                format!("{ctrl}/controls/layout.json"),
            ]
            .into_iter()
            .map(PathBuf::from)
            .collect();
            paths.extend(
                [
                    "inspector",
                    "parent",
                    "writer",
                    "read_update2",
                    "read_update3",
                ]
                .map(|role| PathBuf::from(format!("{release}/{role}.json"))),
            );
            Self {
                layout,
                target,
                paths,
                mounts,
            }
        }
        fn check(&self) -> Result<(), LabError> {
            self.layout.qualify(
                &self.layout.state,
                &self.target,
                &self.target.work_root,
                &self.paths,
                self.mounts.as_bytes(),
            )
        }

        fn with_preserved_capture() -> Self {
            let mut e = Self::new();
            let old = format!("/olmo-campaign-runtime/{}/capture {CAPTURE} rw,", e.layout.window);
            e.mounts = e.mounts.replace(&old, &format!("{CAPTURE_SOURCE} {CAPTURE} ro,"));
            e.layout.schema_version = 3;
            e.layout.profile = READONLY_CAPTURE_PROFILE.into();
            e.layout.capture = Some(DirectoryIdentity {
                path: CAPTURE.into(),
                device: e.layout.state.device,
                inode: PRESERVED_CAPTURE_INODE,
            });
            e
        }
    }

    #[test]
    fn public_inspector_layout_joins_sdk_and_marker_to_readonly_sources() {
        let mut e = Example::with_preserved_capture();
        let sources = serde_json::json!({"olmo_public_inspector.py":"a".repeat(64)});
        let sdk_pin = sagrada_lab::sha256(&lab_core::canonical_record_bytes(&sources).unwrap());
        e.layout.schema_version = 4;
        e.layout.profile = PUBLIC_INSPECTOR_PROFILE.into();
        e.layout.sdk_source_map_sha256 = Some(sdk_pin.clone());
        let sdk = e.layout.sdk();
        e.mounts = e.mounts.replace(SDK, sdk.to_str().unwrap());
        for path in &mut e.paths {
            if let Ok(suffix) = path.strip_prefix(SDK) {
                *path = sdk.join(suffix);
            }
        }
        let marker = Path::new(SCIENCE).join(MARKER_FILE);
        let original = e.layout.private().join("controls").join(MARKER_FILE);
        let line = format!("99 1 259:1 {} {} ro,nosuid,nodev,noexec - ext4 /dev/test rw\n",
                           original.display(), marker.display());
        let missing = e.mounts.clone();
        e.mounts.push_str(&line);
        assert!(e.check().is_err()); // Materialization did not report the marker.
        e.paths.push(marker);
        e.check().unwrap();
        let adapter = lab_core::canonical_record_bytes(&serde_json::json!({
            "schema":"olmo-three-update-target/2","source_sha256":sources})).unwrap();
        e.layout.check_campaign(true, &adapter).unwrap();
        assert!(e.layout.check_campaign(false, &adapter).is_err());
        assert!(e.layout.check_campaign(true, br#"{"schema":"olmo-three-update-target/2","source_sha256":{}}"#).is_err());
        let original_mounts = e.mounts.clone();
        for changed in [line.replace(" ro,", " rw,"), line.replace("/controls/", "/elsewhere/"), String::new()] {
            e.mounts = format!("{missing}{changed}");
            assert!(e.check().is_err());
        }
        e.mounts = original_mounts.replace(sdk.to_str().unwrap(), SDK);
        assert!(e.check().is_err());
        e.layout.schema_version = 3;
        e.layout.profile = READONLY_CAPTURE_PROFILE.into();
        assert!(e.layout.validate().is_err());
    }

    #[test]
    fn selected_service_layout_is_replayable_from_retained_bytes() {
        let e = Example::new();
        e.check().unwrap();
        let bytes = serde_json::to_vec(&e.layout).unwrap();
        let retained: Layout = serde_json::from_slice(&bytes).unwrap();
        retained
            .qualify(
                &e.layout.state,
                &e.target,
                &e.target.work_root,
                &e.paths,
                e.mounts.as_bytes(),
            )
            .unwrap();
        let roots = [
            "/state/lab.sqlite3.artifacts",
            "/state/lab.sqlite3.provider-private",
            "/state/lab.sqlite3.legacy-private",
        ]
        .map(Path::new);
        retained.owns_store(&roots).unwrap();
        assert!(retained
            .owns_store(&[roots[0], roots[0], roots[2]])
            .is_err());
        assert!(retained
            .owns_store(&[roots[0], roots[1], Path::new("/state/unrelated")])
            .is_err());
    }

    #[test]
    fn preserved_capture_layout_and_historical_layout_have_distinct_wire_contracts() {
        let legacy = Example::new();
        legacy.check().unwrap();
        legacy.layout.verify_observed_capture(None).unwrap();
        assert!(legacy.layout.require_preserved_capture().is_err());
        let mut legacy_json = serde_json::to_value(&legacy.layout).unwrap();
        assert!(legacy_json.get("capture").is_none());
        legacy_json["capture"] = serde_json::Value::Null;
        assert!(serde_json::from_value::<Layout>(legacy_json).is_err());

        let (layout, target, paths, mounts) = qualified_preserved_capture_example();
        layout.qualify(&layout.state, &target, &target.work_root, &paths, mounts.as_bytes()).unwrap();
        let bytes = serde_json::to_vec(&layout).unwrap();
        let decoded: Layout = serde_json::from_slice(&bytes).unwrap();
        let capture = decoded.require_preserved_capture().unwrap();
        decoded.verify_observed_capture(Some(capture)).unwrap();
        assert!(decoded.verify_observed_capture(None).is_err());
        let mut other = capture.clone();
        other.inode += 1;
        assert!(decoded.verify_observed_capture(Some(&other)).is_err());
        let mut wrong = decoded.clone();
        wrong.capture = Some(other);
        assert!(wrong.validate().is_err());
        let mut wrong = decoded.clone();
        wrong.capture.as_mut().unwrap().device = decoded.system_device;
        assert!(wrong.validate().is_err());
        let mut wrong = decoded.clone();
        wrong.capture.as_mut().unwrap().path = "/olmo/work".into();
        assert!(wrong.validate().is_err());
        let mut downgraded = decoded;
        downgraded.schema_version = 2;
        downgraded.profile = PROFILE.into();
        assert!(downgraded.validate().is_err());
    }

    #[test]
    fn preserved_capture_requires_exact_read_only_bind_and_exclusive_visibility() {
        let e = Example::with_preserved_capture();
        e.check().unwrap();
        let old_source = format!("/olmo-campaign-runtime/{}/capture", e.layout.window);
        let label = "/olmo/capture ro,nosuid,nodev,noexec";
        for changed in [
            e.mounts.replace(CAPTURE_SOURCE, &old_source),
            e.mounts.replace(label, "/olmo/capture rw,nosuid,nodev,noexec"),
            e.mounts.replace(label, "/olmo/capture ro,nodev,noexec"),
            e.mounts.replace(label, "/olmo/capture ro,nosuid,noexec"),
            e.mounts.replace(label, "/olmo/capture ro,nosuid,nodev"),
            format!("{}95 1 259:1 {CAPTURE_SOURCE} /duplicate ro,nosuid,nodev,noexec - ext4 /dev/test rw\n", e.mounts),
            format!("{}96 1 0:9 / /olmo/capture/export ro - tmpfs tmpfs ro\n", e.mounts),
        ] {
            assert_ne!(e.mounts, changed);
            assert!(e.layout.qualify(&e.layout.state, &e.target, &e.target.work_root,
                                     &e.paths, changed.as_bytes()).is_err());
        }
    }

    #[test]
    fn selected_objects_and_protected_source_identities_remain_bound() {
        let mut e = Example::new();
        let mut work = e.target.work_root.clone();
        work.inode += 1;
        assert!(e
            .layout
            .qualify(
                &e.layout.state,
                &e.target,
                &work,
                &e.paths,
                e.mounts.as_bytes()
            )
            .is_err());
        let mut state = e.layout.state.clone();
        state.inode += 1;
        assert!(e
            .layout
            .qualify(
                &state,
                &e.target,
                &e.target.work_root,
                &e.paths,
                e.mounts.as_bytes()
            )
            .is_err());
        e.paths.push(
            PathBuf::from(DATA_MOUNT)
                .join("olmo-campaign-runtime")
                .join(&e.layout.window)
                .join("work/inputs"),
        );
        assert!(e.check().is_err());
        e.paths.pop();
        e.paths.retain(|p| !p.ends_with("writer.json"));
        assert!(e.check().is_err());
    }

    #[test]
    fn distinct_mount_sources_access_flags_and_complete_aliases_are_required() {
        let original = Example::new();
        let source = original.mounts.clone();
        let window = &original.layout.window;
        let private = format!("/olmo-campaign-runtime/{window}");
        for raw in [
            source.replace(&format!("{private}/work /olmo/work"),&format!("{private}/capture /olmo/work")),
            source.replace("/olmo/work rw,nosuid,nodev,noexec","/olmo/work rw,nosuid,nodev"),
            source.replace("/olmo-science/target.json ro,","/olmo-science/target.json rw,"),
            source.replace("/olmo-science/report-ca.pem ro", "/olmo-science/wrong.pem ro"),
            source.replace("259:1 /rust-authority-2881/state","259:0 /rust-authority-2881/state"),
            format!("{source}88 1 259:1 /olmo-campaign-runtime /extra ro,nosuid,nodev,noexec - ext4 /dev/test rw\n"),
            format!("{source}89 1 259:0 /etc/1sesh/olmo-report-tls-v1 /extra ro - ext4 /dev/test rw\n"),
            format!("{source}90 1 0:2 / /olmo/work/extra rw - tmpfs tmpfs rw\n"),
        ] {
            assert_ne!(raw,source);
            assert!(original.layout.qualify(&original.layout.state,&original.target,&original.target.work_root,
                           &original.paths,raw.as_bytes()).is_err());
        }
    }
}
