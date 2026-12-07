//! Actual isolated mount topology for the disposable Linux fixture. Never used
//! by production or on a host. Requires an explicitly reviewed root drill.
use super::*;
use std::{
    fs,
    os::unix::{
        ffi::OsStrExt,
        fs::{MetadataExt, PermissionsExt},
    },
    path::{Path, PathBuf},
};
pub(super) struct FixtureLayout {
    pub alias: PathBuf,
    pub store: PathBuf,
    pub worker: PathBuf,
    pub layout: Vec<u8>,
    host: PathBuf,
}
fn c(p: &Path) -> Result<std::ffi::CString, LabError> {
    std::ffi::CString::new(p.as_os_str().as_bytes()).map_err(|_| invalid("fixture path"))
}
fn mount(
    source: Option<&Path>,
    target: &Path,
    kind: Option<&str>,
    flags: libc::c_ulong,
    data: Option<&str>,
) -> Result<(), LabError> {
    let s = source.map(c).transpose()?;
    let t = c(target)?;
    let k = kind.map(|v| std::ffi::CString::new(v).unwrap());
    let d = data.map(|v| std::ffi::CString::new(v).unwrap());
    need(
        unsafe {
            libc::mount(
                s.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                t.as_ptr(),
                k.as_ref().map_or(std::ptr::null(), |v| v.as_ptr()),
                flags,
                d.as_ref().map_or(std::ptr::null(), |v| v.as_ptr().cast()),
            )
        } == 0,
        "disposable fixture mount failed",
    )
}
impl FixtureLayout {
    pub(super) fn create() -> Result<Self, LabError> {
        need(
            unsafe { libc::geteuid() } == 0
                && std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref() == Ok("1")
                && Path::new("/root-drill").is_dir(),
            "fixture layout requires explicit disposable root",
        )?;
        // No existing namespace's propagation or mount table is modified.
        need(
            unsafe { libc::unshare(libc::CLONE_NEWNS) } == 0,
            "fixture private mount namespace unavailable",
        )?;
        mount(
            None,
            Path::new("/"),
            None,
            (libc::MS_REC | libc::MS_PRIVATE) as _,
            None,
        )?;
        let host = PathBuf::from("/root-drill/staged-volume");
        let alias = PathBuf::from("/root-drill/staged-target");
        // This exact path must already be a dedicated disposable ext4 filesystem
        // root, supplied by the reviewed harness. Never substitute tmpfs or an
        // ext4 subdirectory: production qualification checks the real mountinfo.
        let rows = fs::read_to_string("/proc/self/mountinfo").map_err(storage)?;
        let matching: Vec<_> = rows
            .lines()
            .filter(|line| {
                let fields: Vec<_> = line.split_whitespace().collect();
                fields.get(4) == Some(&"/root-drill/staged-volume")
            })
            .collect();
        need(
            matching.len() == 1,
            "dedicated disposable ext4 mount required",
        )?;
        let fields: Vec<_> = matching[0].split_whitespace().collect();
        let sep = fields
            .iter()
            .position(|v| *v == "-")
            .ok_or_else(|| invalid("fixture mountinfo separator"))?;
        need(
            fields.get(3) == Some(&"/") && fields.get(sep + 1) == Some(&"ext4"),
            "fixture requires actual ext4 filesystem root",
        )?;
        need(
            fs::read_dir(&host).map_err(storage)?.all(|entry| {
                entry
                    .map(|e| e.file_name() == "lost+found")
                    .unwrap_or(false)
            }),
            "fixture volume is not new/empty",
        )?;
        // The original mount is comparison-only for the non-root child. Without
        // this, the writable backing path would bypass the sealed control bind.
        fs::set_permissions(&host, fs::Permissions::from_mode(0o700)).map_err(storage)?;
        let hm = fs::metadata(&host).map_err(storage)?;
        need(
            hm.uid() == 0 && hm.gid() == 0,
            "fixture host mount must be root-owned",
        )?;
        fs::create_dir(&alias).map_err(storage)?;
        let lab = host.join("lab");
        fs::create_dir(&lab).map_err(storage)?;
        mount(Some(&lab), &alias, None, libc::MS_BIND as _, None)?;
        let restricted =
            libc::MS_BIND | libc::MS_REMOUNT | libc::MS_NODEV | libc::MS_NOSUID | libc::MS_NOEXEC;
        mount(None, &alias, None, restricted as _, None)?;
        for part in ["state", "scratch", "control"] {
            let p = alias.join(part);
            fs::create_dir(&p).map_err(storage)?;
            let cp = c(&p)?;
            need(
                unsafe { libc::chown(cp.as_ptr(), 11001, 11001) } == 0,
                "fixture subtree owner",
            )?;
            fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).map_err(storage)?;
            mount(Some(&p), &p, None, libc::MS_BIND as _, None)?;
            mount(None, &p, None, restricted as _, None)?;
        }
        let worker = alias.join("scratch/worker");
        fs::create_dir(&worker).map_err(storage)?;
        need(
            unsafe { libc::chown(c(&worker)?.as_ptr(), 11001, 11001) } == 0,
            "fixture worker owner",
        )?;
        fs::set_permissions(&worker, fs::Permissions::from_mode(0o700)).map_err(storage)?;
        let m = fs::metadata(&alias).map_err(storage)?;
        let d = m.dev();
        let major = ((d >> 8) & 0xfff) | ((d >> 32) & 0xfffff000);
        let minor = (d & 0xff) | ((d >> 12) & 0xffffff00);
        let layout = record(
            &serde_json::json!({"schema_version":1,"profile":"private_linux_tiny_target_layout_v1","alias":{"path":alias,"device":d,"inode":m.ino()},"host_mount":host,"filesystem_root":"/lab","mount_major":major,"mount_minor":minor}),
        )?;
        Ok(Self {
            store: alias.join("state/lab.sqlite3"),
            alias,
            worker,
            layout,
            host,
        })
    }
    /// Seal after all generated control inputs have been published and before
    /// invoking the unchanged production target verifier.
    pub(super) fn seal_control(&self) -> Result<(), LabError> {
        mount(
            None,
            &self.alias.join("control"),
            None,
            (libc::MS_BIND
                | libc::MS_REMOUNT
                | libc::MS_RDONLY
                | libc::MS_NODEV
                | libc::MS_NOSUID
                | libc::MS_NOEXEC) as _,
            None,
        )
    }
    pub(super) fn cleanup(self) -> Result<(), LabError> {
        for part in ["control", "scratch", "state"] {
            need(
                unsafe { libc::umount2(c(&self.alias.join(part))?.as_ptr(), 0) } == 0,
                "fixture subtree still busy",
            )?;
        }
        need(
            unsafe { libc::umount2(c(&self.alias)?.as_ptr(), 0) } == 0,
            "fixture alias still busy",
        )?;
        need(
            unsafe { libc::umount2(c(&self.host)?.as_ptr(), 0) } == 0,
            "fixture volume still busy",
        )?;
        fs::remove_dir(self.alias)
            .and_then(|_| fs::remove_dir(self.host))
            .map_err(storage)
    }
}
