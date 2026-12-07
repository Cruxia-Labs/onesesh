//! Pure target separation for the enrolled private Linux data bind.
//! Kernel mount observations and actual directory identities are supplied by
//! the fixed verifier, never by an investigator request. This is namespace
//! qualification of the trusted Tiny adapter, not isolation of arbitrary code.
use crate::activation::{DirectoryIdentity, TargetEnrollment};
use lab_core::LabError;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    path::{Component, Path, PathBuf},
};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Layout {
    pub schema_version: u32,
    pub profile: String,
    /// Namespace-visible bind and its actual device/inode.
    pub alias: DirectoryIdentity,
    /// Original host mount point, used only to compare physical path identities.
    pub host_mount: PathBuf,
    /// Root within that filesystem, as recorded by /proc/self/mountinfo.
    pub filesystem_root: PathBuf,
    pub mount_major: u32,
    pub mount_minor: u32,
}
fn need(ok: bool, message: &str) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Invalid(message.into()))
    }
}
pub(crate) fn normalized(p: &Path) -> Result<(), LabError> {
    need(
        p.is_absolute()
            && p.components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "target path is not normalized and absolute",
    )?;
    let rebuilt: PathBuf = p.components().collect();
    need(
        rebuilt.as_os_str() == p.as_os_str() && p.to_str().is_some_and(|s| !s.contains('\0')),
        "target path has noncanonical spelling",
    )
}
fn overlap(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
impl Layout {
    fn physical_root(&self) -> PathBuf {
        self.host_mount
            .join(self.filesystem_root.strip_prefix("/").unwrap())
    }
    pub(crate) fn compare_path(&self, path: &Path) -> Result<PathBuf, LabError> {
        normalized(path)?;
        Ok(match path.strip_prefix(&self.alias.path) {
            Ok(suffix) => self.physical_root().join(suffix),
            Err(_) => path.to_path_buf(),
        })
    }
    pub(crate) fn validate(&self) -> Result<(), LabError> {
        need(
            self.schema_version == 1 && self.profile == "private_linux_tiny_target_layout_v1",
            "unsupported target layout",
        )?;
        for p in [&self.alias.path, &self.host_mount, &self.filesystem_root] {
            normalized(p)?;
        }
        let major = self.mount_major as u64;
        let minor = self.mount_minor as u64;
        let device = (minor & 0xff)
            | ((major & 0xfff) << 8)
            | ((minor & !0xff) << 12)
            | ((major & !0xfff) << 32);
        need(
            self.alias.device == device,
            "mount device differs from directory device",
        )?;
        need(
            self.alias.inode > 0
                && self.alias.device > 0
                && self.alias.path != Path::new("/")
                && self.host_mount != Path::new("/")
                && self.filesystem_root != Path::new("/")
                && !overlap(&self.alias.path, &self.host_mount),
            "ambiguous target bind layout",
        )
    }
}
pub(crate) struct Mount {
    pub(crate) id: String,
    pub(crate) major: u32,
    pub(crate) minor: u32,
    pub(crate) root: PathBuf,
    pub(crate) path: PathBuf,
    pub(crate) options: BTreeSet<String>,
    pub(crate) filesystem: String,
}
fn unescape(s: &str) -> Result<PathBuf, LabError> {
    let mut out = String::new();
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let code: String = chars.by_ref().take(3).collect();
        out.push(match code.as_str() {
            "040" => ' ',
            "011" => '\t',
            "012" => '\n',
            "134" => '\\',
            _ => return Err(LabError::Invalid("unsupported mount escape".into())),
        });
    }
    let p = PathBuf::from(out);
    normalized(&p)?;
    Ok(p)
}
pub(crate) fn mounts(raw: &[u8]) -> Result<Vec<Mount>, LabError> {
    need(
        !raw.is_empty() && raw.len() <= 1024 * 1024,
        "target mount observation bound",
    )?;
    let text = std::str::from_utf8(raw)
        .map_err(|_| LabError::Invalid("mount observation encoding".into()))?;
    let mut result = vec![];
    for line in text.lines() {
        let (left, right) = line
            .split_once(" - ")
            .ok_or_else(|| LabError::Invalid("mount shape".into()))?;
        let a: Vec<_> = left.split_whitespace().collect();
        let b: Vec<_> = right.split_whitespace().collect();
        need(
            a.len() >= 6 && b.len() >= 3 && result.len() < 4096,
            "mount shape/bound",
        )?;
        let (major, minor) = a[2]
            .split_once(':')
            .ok_or_else(|| LabError::Invalid("mount device".into()))?;
        result.push(Mount {
            id: a[0].into(),
            major: major
                .parse()
                .map_err(|_| LabError::Invalid("mount major".into()))?,
            minor: minor
                .parse()
                .map_err(|_| LabError::Invalid("mount minor".into()))?,
            root: unescape(a[3])?,
            path: unescape(a[4])?,
            options: a[5].split(',').map(str::to_owned).collect(),
            filesystem: b[0].into(),
        });
    }
    Ok(result)
}

/// Check the observed namespace and fixed source/control exclusions. All paths
/// remain original strings for I/O; mapping is used only for separation.
pub(crate) fn qualify(
    layout: &Layout,
    actual_alias: &DirectoryIdentity,
    target: &TargetEnrollment,
    actual_target: &DirectoryIdentity,
    protected: &[PathBuf],
    raw_mounts: &[u8],
 ) -> Result<(), LabError> {
    qualify_inner(layout,actual_alias,target,actual_target,protected,raw_mounts,false)
}
/// Explicit composite-provider path. This grants no sender or paid authority;
/// its caller must join the installed release and owned Capacity at this root.
pub(crate) fn qualify_provider_workspace(layout:&Layout,actual_alias:&DirectoryIdentity,target:&TargetEnrollment,actual_target:&DirectoryIdentity,protected:&[PathBuf],raw_mounts:&[u8])->Result<(),LabError>{
    qualify_inner(layout,actual_alias,target,actual_target,protected,raw_mounts,true)
}
fn qualify_inner(layout:&Layout,actual_alias:&DirectoryIdentity,target:&TargetEnrollment,actual_target:&DirectoryIdentity,protected:&[PathBuf],raw_mounts:&[u8],provider_workspace:bool)->Result<(),LabError>{
    layout.validate()?;
    need(
        actual_alias == &layout.alias && actual_target == &target.work_root,
        "target or alias directory identity changed",
    )?;
    need(
        actual_target.device == actual_alias.device && actual_target.inode != actual_alias.inode,
        "target is outside the enrolled data filesystem",
    )?;
    normalized(&target.work_root.path)?;
    let state=layout.alias.path.join("state");
    let control=layout.alias.path.join("control");
    let scratch=layout.alias.path.join("scratch");
    if provider_workspace {
        need(target.work_root.path==state.join("provider-workspaces"),"provider must use exact enrolled capacity root")?;
    } else {
        need(target.work_root.path.starts_with(&scratch)&&target.work_root.path!=scratch,"Tiny writes must use an enrolled scratch descendant")?;
    }
    let write = layout.compare_path(&target.work_root.path)?;
    let extra=if provider_workspace{vec![&control,&scratch]}else{vec![&state,&control]};
    for p in protected.iter().chain(extra) {
        need(!overlap(&write,&layout.compare_path(p)?),"target overlaps protected source or authority")?;
    }
    let rows = mounts(raw_mounts)?;
    let allowed: BTreeSet<_> = [
        layout.host_mount.clone(),
        layout.alias.path.clone(),
        layout.alias.path.join("state"),
        layout.alias.path.join("scratch"),
        layout.alias.path.join("control"),
    ]
    .into_iter()
    .collect();
    need(
        rows.iter()
            .filter(|r| r.major == layout.mount_major && r.minor == layout.mount_minor)
            .all(|r| allowed.contains(&r.path)),
        "unqualified additional alias of the data filesystem",
    )?;
    let host: Vec<_> = rows
        .iter()
        .filter(|r| r.path == layout.host_mount)
        .collect();
    need(
        host.len() == 1
            && host[0].major == layout.mount_major
            && host[0].minor == layout.mount_minor
            && host[0].root == Path::new("/")
            && host[0].filesystem == "ext4",
        "host mount does not bind physical comparison paths",
    )?;
    for name in ["", "state", "scratch", "control"] {
        let path = layout.alias.path.join(name);
        let selected: Vec<_> = rows.iter().filter(|r| path.starts_with(&r.path)).collect();
        let length = selected
            .iter()
            .map(|r| r.path.as_os_str().len())
            .max()
            .unwrap_or(0);
        let visible: Vec<_> = selected
            .into_iter()
            .filter(|r| r.path.as_os_str().len() == length)
            .collect();
        need(visible.len() == 1, "missing or ambiguous target mount")?;
        let row = visible[0];
        let backing = row.root.join(path.strip_prefix(&row.path).unwrap());
        need(
            row.major == layout.mount_major
                && row.minor == layout.mount_minor
                && row.filesystem == "ext4"
                && backing == layout.filesystem_root.join(name)
                && ["noexec", "nodev", "nosuid"]
                    .iter()
                    .all(|v| row.options.contains(*v)),
            "target mount backing or restrictions changed",
        )?;
        if !name.is_empty() {
            let expected = if name == "control" { "ro" } else { "rw" };
            let forbidden = if name == "control" { "rw" } else { "ro" };
            need(
                row.options.contains(expected) && !row.options.contains(forbidden),
                "target mount write policy changed",
            )?;
            need(
                !rows
                    .iter()
                    .any(|r| r.path != path && r.path.starts_with(&path)),
                "nested target bind is not qualified",
            )?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::activation::FilePin;
    fn fixture() -> (Layout, TargetEnrollment, Vec<PathBuf>, Vec<u8>) {
        let l = Layout {
            schema_version: 1,
            profile: "private_linux_tiny_target_layout_v1".into(),
            alias: DirectoryIdentity {
                path: "/var/lib/lab".into(),
                device: 66305,
                inode: 10,
            },
            host_mount: "/srv/private".into(),
            filesystem_root: "/authority".into(),
            mount_major: 259,
            mount_minor: 1,
        };
        let t = TargetEnrollment {
            capability_id: "tiny".into(),
            adapter_config: FilePin {
                path: "/var/lib/lab/control/tiny.json".into(),
                sha256: "a".repeat(64),
            },
            work_root: DirectoryIdentity {
                path: "/var/lib/lab/scratch/tiny".into(),
                device: 66305,
                inode: 20,
            },
        };
        let p = vec![
            "/srv/private/runtime".into(),
            "/srv/private/retired".into(),
            "/srv/private/capture".into(),
            "/var/lib/lab/control/tiny.json".into(),
            "/var/lib/lab/scratch/handoff".into(),
        ];
        let m=b"9 0 259:1 / /srv/private ro,noexec,nosuid,nodev - ext4 /dev/x rw\n1 0 259:1 /authority /var/lib/lab ro,noexec,nosuid,nodev - ext4 /dev/x rw\n2 1 259:1 /authority/state /var/lib/lab/state rw,noexec,nosuid,nodev - ext4 /dev/x rw\n3 1 259:1 /authority/scratch /var/lib/lab/scratch rw,noexec,nosuid,nodev - ext4 /dev/x rw\n4 1 259:1 /authority/control /var/lib/lab/control ro,noexec,nosuid,nodev - ext4 /dev/x rw\n".to_vec();
        (l, t, p, m)
    }
    #[test]
    fn separate_scratch_with_read_only_control_passes() {
        let (l, t, p, m) = fixture();
        assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, &m).is_ok());
    }
    #[test]
    fn physical_alias_and_both_overlap_directions_refuse() {
        let (l, t, mut p, m) = fixture();
        for path in [
            "/srv/private/authority/scratch/tiny",
            "/srv/private/authority/scratch/tiny/input",
            "/srv/private/authority/scratch",
        ] {
            p.push(path.into());
            assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, &m).is_err());
            p.pop();
        }
    }
    #[test]
    fn nested_bind_backing_substitution_and_write_policy_refuse() {
        let (l, t, p, m) = fixture();
        let nested = [
            m.clone(),
            b"5 3 259:1 /state /var/lib/lab/scratch/tiny rw,noexec,nosuid,nodev - ext4 /dev/x rw\n"
                .to_vec(),
        ]
        .concat();
        assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, &nested).is_err());
        for (a, b) in [
            ("/authority/scratch", "/other/scratch"),
            ("/var/lib/lab/control ro", "/var/lib/lab/control rw"),
            ("noexec,", ""),
        ] {
            let bad = String::from_utf8(m.clone()).unwrap().replace(a, b);
            assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn changed_directory_identity_and_scratch_parent_refuse() {
        let (l, mut t, p, m) = fixture();
        let mut actual = t.work_root.clone();
        actual.inode += 1;
        assert!(qualify(&l, &l.alias, &t, &actual, &p, &m).is_err());
        t.work_root.path = "/var/lib/lab/scratch".into();
        assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, &m).is_err());
    }
    #[test]
    fn fabricated_host_mapping_cannot_hide_physical_overlap() {
        let (mut l, t, mut p, m) = fixture();
        p.push("/srv/private/authority/scratch/tiny".into());
        l.host_mount = "/fabricated".into();
        assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, &m).is_err());
    }
    #[test]
    fn additional_data_filesystem_alias_refuses_even_outside_the_known_branches() {
        let (l, t, p, mut m) = fixture();
        m.extend_from_slice(b"10 0 259:1 /authority/state /unexpected/state ro,noexec,nosuid,nodev - ext4 /dev/x rw\n");
        assert!(qualify(&l, &l.alias, &t, &t.work_root, &p, &m).is_err());
    }

    #[test]
    fn composite_provider_capacity_path_keeps_namespace_and_exclusion_guards(){
        let(l,mut t,mut p,m)=fixture();t.work_root.path=l.alias.path.join("state/provider-workspaces");
        qualify_provider_workspace(&l,&l.alias,&t,&t.work_root,&p,&m).unwrap();
        assert!(qualify(&l,&l.alias,&t,&t.work_root,&p,&m).is_err());
        let mut wrong=t.clone();wrong.work_root.path=l.alias.path.join("state");assert!(qualify_provider_workspace(&l,&l.alias,&wrong,&wrong.work_root,&p,&m).is_err());
        wrong=t.clone();wrong.work_root.path=l.alias.path.join("state/other");assert!(qualify_provider_workspace(&l,&l.alias,&wrong,&wrong.work_root,&p,&m).is_err());
        wrong=t.clone();wrong.work_root.device+=1;assert!(qualify_provider_workspace(&l,&l.alias,&wrong,&wrong.work_root,&p,&m).is_err());
        p.push(l.alias.path.join("state/provider-workspaces/private-source"));assert!(qualify_provider_workspace(&l,&l.alias,&t,&t.work_root,&p,&m).is_err());
    }
}
