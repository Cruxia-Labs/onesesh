//! First integrated phase of the owned lifecycle drill: actual private mount
//! topology, installed child identity and protected collector IPC. The served
//! host report is generated. This phase alone cannot enroll or dispatch work.
use super::*;
use std::{
    fs,
    io::Write,
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
fn command() -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: "generated-staged-custody".into(),
        expected_head: None,
        preconditions: Default::default(),
        command_type: core::staged::ENROLL_COMMAND.into(),
        payload: serde_json::json!({"policy_sha256":"a".repeat(64)}),
    }
}
#[test]
#[ignore = "only installed UID11001 child of reviewed disposable namespace drill"]
fn staged_transport_installed_child() {
    assert_eq!(
        std::env::var("ONESESH_STAGED_TRANSPORT_CHILD").as_deref(),
        Ok("1")
    );
    assert_eq!(unsafe { libc::getuid() }, 11001);
    assert_eq!(unsafe { libc::geteuid() }, 11001);
    assert_eq!(unsafe { libc::getgid() }, 11001);
    assert_eq!(unsafe { libc::getegid() }, 11001);
    let status = fs::read_to_string("/proc/self/status").unwrap();
    for k in ["CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"] {
        assert!(status
            .lines()
            .any(|s| s == format!("{k}:\t0000000000000000")));
    }
    assert!(status.lines().any(|s| s == "NoNewPrivs:\t1"));
    let image = crate::held_self_image::HeldSelfImage::inspect(
        &std::env::var("ONESESH_OWNED_WINDOW_IMAGE").unwrap(),
        &fs::read_to_string("/proc/sys/kernel/random/boot_id")
            .unwrap()
            .trim(),
    )
    .unwrap();
    let layout_raw = fs::read("/opt/onesesh-staged-fixture/control/layout.json").unwrap();
    let layout: crate::activation_targets::Layout = serde_json::from_slice(&layout_raw).unwrap();
    let worker = layout.alias.path.join("scratch/worker");
    let m = fs::metadata(&worker).unwrap();
    let target = crate::activation::TargetEnrollment {
        capability_id: "generated".into(),
        adapter_config: crate::activation::FilePin {
            path: "/etc/onesesh-tiny-sender-v2.json".into(),
            sha256: "a".repeat(64),
        },
        work_root: crate::activation::DirectoryIdentity {
            path: worker,
            device: m.dev(),
            inode: m.ino(),
        },
    };
    crate::activation_targets::qualify(
        &layout,
        &layout.alias,
        &target,
        &target.work_root,
        &[],
        &fs::read("/proc/self/mountinfo").unwrap(),
    )
    .unwrap();
    let path = Path::new("/opt/onesesh-staged-fixture/control/collector-client.json");
    let raw = fs::read(path).unwrap();
    let c: crate::tiny_host_observer::ClientEnrollment = serde_json::from_slice(&raw).unwrap();
    let collector =
        crate::tiny_host_observer::FixedTinyCollector::load(path, &sagrada_lab::sha256(&raw))
            .unwrap();
    let source = collector
        .observe(
            &command(),
            &c.generation,
            &c.activation_sha256,
            &c.target_sha256,
        )
        .unwrap();
    assert!(source.is_fresh());
    image.check().unwrap();
    println!("ACTUAL_NAMESPACE_IMAGE_AND_IPC; GENERATED_HOST_MEASUREMENTS; NO_POLICY_OR_START");
}
#[test]
#[ignore = "requires reviewed disposable root container with private mount namespace capability"]
fn staged_namespace_transport_root_drill() {
    assert_eq!(unsafe { libc::geteuid() }, 0);
    assert_eq!(
        std::env::var("ONESESH_OWNED_WINDOW_DISPOSABLE_ROOT").as_deref(),
        Ok("1")
    );
    let layout = staged_fixture_mount::FixtureLayout::create().unwrap();
    let control = Path::new("/opt/onesesh-staged-fixture/control");
    fs::create_dir(control.parent().unwrap()).unwrap();
    fs::create_dir(control).unwrap();
    let mut fixture: serde_json::Value = serde_json::from_str(include_str!(
        "../../tests/fixtures/collector6/owned_components.json"
    ))
    .unwrap();
    let mut client: crate::tiny_host_observer::ClientEnrollment =
        serde_json::from_value(fixture["client"].take()).unwrap();
    let mut response: ObservedResponse =
        serde_json::from_value(fixture["response"].take()).unwrap();
    response.command_request_sha256 = request_hash(&command()).unwrap();
    let channel = staged_fixture_channel::GeneratedRootChannel::install(
        &mut client,
        &control.join("collector-client.json"),
    )
    .unwrap();
    let mut lf = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o444)
        .open(control.join("layout.json"))
        .unwrap();
    lf.write_all(&layout.layout).unwrap();
    lf.sync_all().unwrap();
    drop(lf);
    layout.seal_control().unwrap();
    let raw = fs::read("/proc/self/exe").unwrap();
    assert!(raw.len() <= 128 * 1024 * 1024);
    let sha = sagrada_lab::sha256(&raw);
    let release = PathBuf::from(format!("/opt/research-lab-rust/sha256-{sha}"));
    fs::create_dir_all(release.parent().unwrap()).unwrap();
    fs::create_dir(&release).unwrap();
    let executable = release.join("labd");
    let mut f = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o555)
        .open(&executable)
        .unwrap();
    f.write_all(&raw).unwrap();
    f.sync_all().unwrap();
    drop(f);
    fs::set_permissions(&executable, fs::Permissions::from_mode(0o555)).unwrap();
    let mut c = Command::new(&executable);
    c.args([
        "--exact",
        "existing_host::storage_v3::staged_transport_linux_tests::staged_transport_installed_child",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ONESESH_STAGED_TRANSPORT_CHILD", "1")
    .env("ONESESH_OWNED_WINDOW_IMAGE", sha)
    .stdin(Stdio::null())
    .stdout(Stdio::inherit())
    .stderr(Stdio::inherit());
    unsafe {
        c.pre_exec(|| {
            for cap in 0..64 {
                if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0
                    && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
                {
                    return Err(std::io::Error::last_os_error());
                }
            }
            if libc::setgroups(0, std::ptr::null()) != 0
                || libc::setgid(11001) != 0
                || libc::setuid(11001) != 0
                || libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = c.spawn().unwrap();
    channel.serve_one(response).unwrap();
    assert!(child.wait().unwrap().success());
    channel.cleanup().unwrap();
    fs::remove_file(executable).unwrap();
    fs::remove_dir(release).unwrap();
    layout.cleanup().unwrap();
}
