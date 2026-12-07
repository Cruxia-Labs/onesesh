//! Deterministic replay of the fixed service reader's retained source facts.
use super::*;
const SLICE: &str = "oneseshtiny.slice";

struct WorkerUnits {
    socket: &'static str,
    template: &'static str,
    prefix: &'static str,
    listener: &'static str,
}

const LEGACY_UNITS: WorkerUnits = WorkerUnits {
    socket: "onesesh-tiny-host-v2.socket",
    template: "onesesh-tiny-host-v2@.service",
    prefix: "onesesh-tiny-host-v2@",
    listener: "/run/onesesh-tiny-host-v2.sock (Stream)",
};
const POLICY_UNITS: WorkerUnits = WorkerUnits {
    socket: "onesesh-tiny-host-policy-v1.socket",
    template: "onesesh-tiny-host-policy-v1@.service",
    prefix: "onesesh-tiny-host-policy-v1@",
    listener: "/run/onesesh-tiny-host-policy-v1.sock (Stream)",
};
const COMMON: [&str; 11] = [
    "Id",
    "Names",
    "LoadState",
    "ActiveState",
    "SubState",
    "FragmentPath",
    "SourcePath",
    "DropInPaths",
    "NeedDaemonReload",
    "Transient",
    "ControlGroup",
];
const SOCKET_FIELDS: [&str; 9] = [
    "Listen",
    "Accept",
    "Triggers",
    "SocketUser",
    "SocketGroup",
    "SocketMode",
    "Backlog",
    "MaxConnections",
    "NConnections",
];
const SLICE_FIELDS: [&str; 4] = [
    "CPUQuotaPerSecUSec",
    "MemoryMax",
    "MemorySwapMax",
    "TasksMax",
];
const INSTANCE_FIELDS: [&str; 15] = [
    "Type",
    "MainPID",
    "ExecMainPID",
    "ControlPID",
    "InvocationID",
    "User",
    "Group",
    "Slice",
    "NoNewPrivileges",
    "CapabilityBoundingSet",
    "Restart",
    "KillMode",
    "RuntimeMaxUSec",
    "LimitFSIZE",
    "ExecStart",
];
const KERNEL: [&str; 9] = [
    "cpu.max",
    "memory.max",
    "memory.swap.max",
    "pids.max",
    "memory.current",
    "pids.current",
    "cgroup.events",
    "memory.events",
    "pids.events",
];
const LIMITS: [(&str, &str); 4] = [
    ("cpu.max", "50000 100000"),
    ("memory.max", "536870912"),
    ("memory.swap.max", "0"),
    ("pids.max", "64"),
];
type Properties = BTreeMap<String, String>;
fn digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|c| c.is_ascii_digit())
}
fn instance(unit: &str, worker_units: &WorkerUnits) -> bool {
    let Some(mid) = unit
        .strip_prefix(worker_units.prefix)
        .and_then(|s| s.strip_suffix(".service"))
    else {
        return false;
    };
    let mut b = mid.as_bytes();
    let mut count = 0;
    while !b.is_empty() {
        count += 1;
        if count > 180 {
            return false;
        }
        if b[0].is_ascii_alphanumeric() || b"_.:-".contains(&b[0]) {
            b = &b[1..];
        } else if b.len() >= 4
            && b[..2] == *b"\\x"
            && b[2..4]
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
        {
            b = &b[4..];
        } else {
            return false;
        }
    }
    count > 0
}
fn kind(unit: &str, worker_units: &WorkerUnits) -> Result<&'static str, LabError> {
    if unit == worker_units.socket {
        Ok("socket")
    } else if unit == SLICE {
        Ok("slice")
    } else if instance(unit, worker_units) {
        Ok("instance")
    } else {
        Err(bad())
    }
}
fn ascii(v: &Value, max: usize, empty: bool) -> Result<String, LabError> {
    let raw = bytes(v, max, empty)?;
    need(raw.is_ascii())?;
    String::from_utf8(raw).map_err(|_| bad())
}
fn units(v: &Value, worker_units: &WorkerUnits) -> Result<BTreeMap<String, Value>, LabError> {
    let s = ascii(v, 16384, true)?;
    let mut rows: BTreeMap<String, Value> = BTreeMap::new();
    for line in s.lines().filter(|l| !l.trim().is_empty()) {
        let p: Vec<_> = line.split_whitespace().collect();
        need(p.len() >= 5 && rows.len() < 4)?;
        kind(p[0], worker_units)?;
        need(
            rows.insert(p[0].into(), json!({"load":p[1],"active":p[2],"sub":p[3]}))
                .is_none(),
        )?;
    }
    need(rows.keys().filter(|n| instance(n, worker_units)).count() <= 2)?;
    Ok(rows)
}
fn properties(v: &Value, unit: &str, worker_units: &WorkerUnits) -> Result<Properties, LabError> {
    let s = ascii(v, 16384, false)?;
    let extra: &[&str] = match kind(unit, worker_units)? {
        "socket" => &SOCKET_FIELDS,
        "slice" => &SLICE_FIELDS,
        _ => &INSTANCE_FIELDS,
    };
    let mut rows = BTreeMap::new();
    for line in s.lines() {
        let (k, v) = line.split_once('=').ok_or_else(bad)?;
        need(
            (COMMON.contains(&k) || extra.contains(&k))
                && v.bytes().all(|c| c == 9 || (32..=126).contains(&c))
                && rows.insert(k.into(), v.into()).is_none(),
        )?;
    }
    Ok(rows)
}
fn is(p: &Properties, k: &str, v: &str) -> bool {
    p.get(k).is_some_and(|a| a == v)
}
fn manager_checks(unit: &str, p: &Properties, worker_units: &WorkerUnits) -> Result<Value, LabError> {
    let kind = kind(unit, worker_units)?;
    let fragment = if kind == "instance" { worker_units.template } else { unit };
    let mut expected = BTreeMap::from([
        ("Id", unit.to_string()),
        ("Names", unit.to_string()),
        ("LoadState", "loaded".into()),
        ("FragmentPath", format!("/etc/systemd/system/{fragment}")),
        ("SourcePath", String::new()),
        ("DropInPaths", String::new()),
        ("NeedDaemonReload", "no".into()),
        ("Transient", "no".into()),
    ]);
    let extra: &[(&str, &str)] = match kind {
        "socket" => &[
            ("ActiveState", "active"),
            ("SubState", "listening"),
            ("Accept", "yes"),
            ("Listen", worker_units.listener),
            ("SocketUser", "root"),
            ("SocketMode", "0660"),
            ("Backlog", "2"),
            ("MaxConnections", "2"),
        ],
        "slice" => &[
            ("CPUQuotaPerSecUSec", "500ms"),
            ("MemoryMax", "536870912"),
            ("MemorySwapMax", "0"),
            ("TasksMax", "64"),
        ],
        _ => &[
            ("Type", "exec"),
            ("User", "root"),
            ("Group", "root"),
            ("Slice", SLICE),
            ("ControlPID", "0"),
            ("NoNewPrivileges", "yes"),
            ("CapabilityBoundingSet", ""),
            ("Restart", "no"),
            ("KillMode", "control-group"),
            ("RuntimeMaxUSec", "5min 40s"),
            ("LimitFSIZE", "33554432"),
        ],
    };
    for (k, v) in extra {
        expected.insert(*k, (*v).into());
    }
    let mut checks: serde_json::Map<String, Value> = expected
        .iter()
        .map(|(k, v)| ((*k).into(), json!(is(p, k, v))))
        .collect();
    if kind == "socket" {
        let ok = p.get("Triggers").is_some_and(|s| {
            let a: Vec<_> = s.split_whitespace().collect();
            a.len() <= 2
                && a.iter().copied().collect::<BTreeSet<_>>().len() == a.len()
                && a.iter().all(|x| instance(x, worker_units))
        });
        checks.insert("Triggers".into(), json!(ok));
    } else if kind == "slice" {
        checks.insert(
            "state".into(),
            json!(
                (is(p, "ActiveState", "inactive") && is(p, "SubState", "dead"))
                    || (is(p, "ActiveState", "active") && is(p, "SubState", "active"))
            ),
        );
    }
    Ok(Value::Object(checks))
}
fn stamp(v: &Value, kind: &str) -> Result<(), LabError> {
    keys(
        v,
        &[
            "device", "inode", "mode", "uid", "gid", "links", "bytes", "mtime_ns", "ctime_ns",
        ],
    )?;
    for (k, n) in v.as_object().ok_or_else(bad)? {
        num(n, matches!(k.as_str(), "device" | "inode" | "links"))?;
    }
    need(v["uid"] == 0)?;
    let mode = num(&v["mode"], false)?;
    match kind {
        "unit" => need(
            mode & 0o170000 == 0o100000
                && mode & 0o7777 == 0o444
                && v["gid"] == 0
                && v["links"] == 1
                && num(&v["bytes"], true)? > 0,
        ),
        "worker_socket" => need(mode & 0o170000 == 0o140000 && mode & 0o7777 == 0o660),
        "manager_socket" => need(mode & 0o170000 == 0o140000),
        _ => Err(bad()),
    }
}
fn manager(v: &Value) -> Result<(), LabError> {
    keys(
        v,
        &[
            "socket",
            "credentials_base64",
            "comm_base64",
            "pid",
            "uid",
            "gid",
        ],
    )?;
    stamp(&v["socket"], "manager_socket")?;
    let raw = bytes(&v["credentials_base64"], 12, false)?;
    let mut expected = Vec::new();
    expected.extend(1i32.to_ne_bytes());
    expected.extend(0u32.to_ne_bytes());
    expected.extend(0u32.to_ne_bytes());
    need(
        raw == expected
            && v["pid"] == 1
            && v["uid"] == 0
            && v["gid"] == 0
            && ascii(&v["comm_base64"], 32, false)?.trim() == "systemd",
    )
}
fn kernel(v: &Value) -> Result<Value, LabError> {
    if v.is_null() {
        return Ok(Value::Null);
    }
    keys(v, &["location", "originals"])?;
    keys(&v["location"], &["device", "inode"])?;
    num(&v["location"]["device"], true)?;
    num(&v["location"]["inode"], true)?;
    keys(&v["originals"], &KERNEL)?;
    let mut values = BTreeMap::new();
    for name in KERNEL {
        values.insert(
            name,
            ascii(&v["originals"][name], 2048, false)?
                .trim()
                .to_string(),
        );
    }
    for (name, _) in LIMITS {
        let a: Vec<_> = values[name].split(' ').collect();
        need(
            (a.len() == 1 || a.len() == 2)
                && (a[0] == "max" || digits(a[0]))
                && (a.len() == 1 || digits(a[1])),
        )?;
    }
    for name in ["memory.current", "pids.current"] {
        need(digits(&values[name]))?;
    }
    for (name, required) in [
        ("cgroup.events", &["populated", "frozen"][..]),
        ("memory.events", &["oom", "oom_kill"][..]),
        ("pids.events", &["max"][..]),
    ] {
        let mut seen = BTreeSet::new();
        for line in values[name].lines() {
            let p: Vec<_> = line.split_whitespace().collect();
            need(
                p.len() == 2
                    && !p[0].is_empty()
                    && p[0].bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                    && digits(p[1])
                    && seen.insert(p[0]),
            )?;
        }
        need(required.iter().all(|k| seen.contains(k)))?;
    }
    Ok(json!({"location":v["location"],"values":values}))
}
fn process(unit: &str, v: &Value, p: &Properties) -> Result<(), LabError> {
    keys(v, &["projection", "originals"])?;
    keys(&v["originals"], &["stat", "status", "cgroup"])?;
    keys(
        &v["projection"],
        &[
            "pid",
            "invocation_id",
            "cgroup",
            "start_ticks",
            "current_image_or_container_verified",
        ],
    )?;
    let pid = p.get("MainPID").ok_or_else(bad)?;
    need(digits(pid) && is(p, "ExecMainPID", pid))?;
    let pidnum = pid.parse::<u32>().map_err(|_| bad())?;
    need(pidnum > 1 && pidnum <= i32::MAX as u32)?;
    let inv = p.get("InvocationID").ok_or_else(bad)?;
    need(
        inv.len() == 32
            && inv
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
            && inv != &"0".repeat(32),
    )?;
    let group = format!("/oneseshtiny.slice/{unit}");
    need(is(p, "ControlGroup", &group))?;
    let stat = ascii(&v["originals"]["stat"], 16384, false)?;
    need(stat.starts_with(&format!("{pid} (")))?;
    let tail = stat.rsplit_once(')').ok_or_else(bad)?.1;
    let fields: Vec<_> = tail.split_whitespace().collect();
    need(fields.len() >= 20 && digits(fields[19]))?;
    let ticks = fields[19].parse::<u64>().map_err(|_| bad())?;
    need(ascii(&v["originals"]["cgroup"], 16384, false)? == format!("0::{group}\n"))?;
    let status = ascii(&v["originals"]["status"], 16384, false)?;
    let rows: Vec<_> = status.lines().collect();
    for key in ["Uid:", "Gid:"] {
        let matching: Vec<Vec<_>> = rows
            .iter()
            .filter(|l| l.starts_with(key))
            .map(|l| l.split_whitespace().collect())
            .collect();
        need(matching == vec![vec![key, "0", "0", "0", "0"]])?;
    }
    need(rows.contains(&"NoNewPrivs:\t1"))?;
    for key in ["CapEff:", "CapPrm:", "CapInh:", "CapBnd:", "CapAmb:"] {
        let matching: Vec<Vec<_>> = rows
            .iter()
            .filter(|l| l.starts_with(key))
            .map(|l| l.split_whitespace().collect())
            .collect();
        need(
            matching.len() == 1
                && matching[0].len() == 2
                && u64::from_str_radix(matching[0][1], 16).map_err(|_| bad())? == 0,
        )?;
    }
    need(
        v["projection"]
            == json!({"pid":pidnum,"invocation_id":inv,"cgroup":group,"start_ticks":ticks,"current_image_or_container_verified":false}),
    )
}
fn component(raw: &[u8], report: &Value, r: &ObservedResponse, worker_units: &WorkerUnits) -> Result<Value, LabError> {
    let s = decode(raw, true)?;
    keys(
        &s,
        &[
            "schema_version",
            "profile",
            "manager_first",
            "manager_last",
            "manager_list_first_base64",
            "manager_list_last_base64",
            "manager_properties_first",
            "manager_properties_last",
            "unit_files",
            "socket",
            "slice_first",
            "slice_last",
            "processes",
        ],
    )?;
    need(s["schema_version"] == 1 && s["profile"] == "fixed_tiny_worker_service_original_v1")?;
    manager(&s["manager_first"])?;
    need(s["manager_first"] == s["manager_last"])?;
    let listed = units(&s["manager_list_first_base64"], worker_units)?;
    need(listed == units(&s["manager_list_last_base64"], worker_units)?)?;
    let names: Vec<_> = listed.keys().map(String::as_str).collect();
    keys(&s["manager_properties_first"], &names)?;
    keys(&s["manager_properties_last"], &names)?;
    let mut props = BTreeMap::new();
    let mut checks = serde_json::Map::new();
    for (unit, state) in &listed {
        let p = properties(&s["manager_properties_first"][unit], unit, worker_units)?;
        need(
            p == properties(&s["manager_properties_last"][unit], unit, worker_units)?
                && is(&p, "Id", unit)
                && is(&p, "LoadState", text(&state["load"])?)
                && is(&p, "ActiveState", text(&state["active"])?)
                && is(&p, "SubState", text(&state["sub"])?),
        )?;
        checks.insert(unit.clone(), manager_checks(unit, &p, worker_units)?);
        props.insert(unit.clone(), p);
    }
    let expected_units = [worker_units.socket, worker_units.template, SLICE];
    keys(&s["unit_files"], &expected_units)?;
    for unit in expected_units {
        let item = &s["unit_files"][unit];
        keys(item, &["stamp", "body_base64"])?;
        stamp(&item["stamp"], "unit")?;
        need(
            bytes(&item["body_base64"], 8192, false)?.len() as u64
                == num(&item["stamp"]["bytes"], true)?,
        )?;
    }
    stamp(&s["socket"], "worker_socket")?;
    let before = kernel(&s["slice_first"])?;
    let after = kernel(&s["slice_last"])?;
    need(before.is_null() == after.is_null())?;
    if !before.is_null() {
        need(
            before["location"] == after["location"]
                && LIMITS
                    .iter()
                    .all(|(k, _)| before["values"][*k] == after["values"][*k]),
        )?;
    }
    let instance_names: Vec<_> = listed
        .keys()
        .filter(|n| instance(n, worker_units))
        .map(String::as_str)
        .collect();
    let running: Vec<_> = instance_names
        .iter()
        .copied()
        .filter(|n| {
            is(&props[*n], "ActiveState", "active") && is(&props[*n], "SubState", "running")
        })
        .collect();
    keys(&s["processes"], &running)?;
    need(!after.is_null() || running.is_empty())?;
    for n in &running {
        process(n, &s["processes"][*n], &props[*n])?;
    }
    let empty = BTreeMap::new();
    let socket = props.get(worker_units.socket).unwrap_or(&empty);
    checks.insert("socket_custody".into(),json!({"gid_matches_manager":is(socket,"SocketGroup",&num(&s["socket"]["gid"],false)?.to_string()),
        "bounded_current_connections":socket.get("NConnections").is_some_and(|v|digits(v)&&v.parse::<u64>().is_ok_and(|n|n<=2))}));
    if !after.is_null() {
        let mut c = serde_json::Map::new();
        for (k, v) in LIMITS {
            c.insert(k.into(), json!(after["values"][k] == v));
        }
        let slice = props.get(SLICE).unwrap_or(&empty);
        c.insert(
            "manager_group_matches".into(),
            json!(is(slice, "ControlGroup", "/oneseshtiny.slice")),
        );
        c.insert(
            "manager_active".into(),
            json!(is(slice, "ActiveState", "active") && is(slice, "SubState", "active")),
        );
        checks.insert("existing_slice_kernel".into(), Value::Object(c));
    }
    checks.insert(
        "instances".into(),
        json!({"running_or_not_instantiated":running.len()==instance_names.len()}),
    );
    let missing: Vec<_> = [worker_units.socket, SLICE]
        .into_iter()
        .filter(|n| !listed.contains_key(*n))
        .collect();
    let mut all = true;
    for v in checks.values() {
        all &= all_checks(v)?;
    }
    let status = if !missing.is_empty() {
        "unavailable"
    } else if all {
        "matched"
    } else {
        "mismatch"
    };
    let instances: serde_json::Map<String, Value> = instance_names
        .iter()
        .map(|n| {
            (
                (*n).into(),
                if running.contains(n) {
                    s["processes"][*n]["projection"].clone()
                } else {
                    json!({"state":listed[*n]})
                },
            )
        })
        .collect();
    let mut expected = json!({"schema_version":1,"profile":"fixed_tiny_worker_service_inspection_v1","status":status,"checks":checks,
        "unloaded_units":missing,"socket":s["socket"],"manager":{"pid":s["manager_first"]["pid"],"uid":s["manager_first"]["uid"],"gid":s["manager_first"]["gid"]},
        "template":{"unit":worker_units.template,"sha256":sagrada_lab::sha256(&bytes(&s["unit_files"][worker_units.template]["body_base64"],8192,false)?),"current_instance_properties_observed":!instance_names.is_empty()},
        "instance_state":if instance_names.is_empty(){"not_instantiated"}else if running.len()==instance_names.len(){"running"}else{"present_not_running"},
        "instances":instances,"slice_enforcement":if after.is_null(){"checked_when_instantiated"}else{"observed_existing_cgroup"},"slice":after,
        "installed_package_joined":false,"actual_container_verified":false,"complete_competing_scope_verified":false,"kernel_listener_owner_verified":false,
        "dispatch_authority":false,"capacity_reserved":false,"operationally_qualified":false});
    for k in [
        "started_monotonic_ns",
        "completed_monotonic_ns",
        "source_body_sha256",
        "source_body_bytes",
    ] {
        expected[k] = report[k].clone();
    }
    need(*report == expected)?;
    source(report, raw)?;
    interval(report, r)?;
    Ok(s)
}

pub(in crate::tiny_host_observer) fn package(
    r: &ObservedResponse,
    e: &ClientEnrollment,
) -> Result<(Value, Value), LabError> {
    let m = decode(&original(r, "worker_manifest")?, true)?;
    let f = decode(&original(r, "worker_files")?, true)?;
    keys(
        &m,
        &[
            "schema_version",
            "profile",
            "supervisor_executable",
            "coordinator_unit",
            "access",
            "image_id",
            "daemon_uid",
            "daemon_gid",
            "files",
        ],
    )?;
    let (name, image) = match text(&m["profile"])? {
        "fixed_worker_service_release_v2" => ("onesesh-tiny-host-v2", IMAGE),
        "fixed_policy_worker_service_release_v1" => (
            "onesesh-tiny-host-policy-v1",
            crate::tiny_release::POLICY_IMAGE,
        ),
        _ => return Err(bad()),
    };
    need(
        m["schema_version"] == 2
            && m["access"] == "start-and-collect"
            && m["image_id"] == image
            && m["daemon_uid"] == e.client_uid
            && m["daemon_gid"] == e.client_gid,
    )?;
    // The protected collector config pins the selected manifest hash. Its exact
    // acquisition is authenticated by the installed config/archive, not by JSON.
    let peer = decode(&original(r, "coordinator_peer")?, true)?;
    need(
        peer["uid"] == e.client_uid
            && peer["gid"] == e.client_gid
            && peer["unit"]["path"]
                == format!("/etc/systemd/system/{}", text(&m["coordinator_unit"])?),
    )?;
    let exe = text(&m["supervisor_executable"])?;
    let h = exe
        .strip_prefix(format!("/opt/{name}/").as_str())
        .and_then(|s| s.strip_suffix("/supervisor.pyz"))
        .ok_or_else(bad)?;
    lab_core::validate_digest(h)?;
    let config = format!("/etc/{name}.json");
    let socket = format!("/etc/systemd/system/{name}.socket");
    let service = format!("/etc/systemd/system/{name}@.service");
    let slice = format!("/etc/systemd/system/{SLICE}");
    let paths = [exe, &config, &socket, &service, &slice];
    keys(&m["files"], &paths)?;
    keys(&f, &["profile", "files"])?;
    need(f["profile"] == "protected_worker_package_files_v1")?;
    keys(&f["files"], &paths)?;
    for path in paths {
        let p = &m["files"][path];
        keys(p, &["sha256", "bytes", "mode", "uid", "gid"])?;
        digest(&p["sha256"])?;
        need(
            num(&p["bytes"], true)? <= 2 * 1024 * 1024
                && p["mode"] == "0444"
                && p["uid"] == 0
                && p["gid"] == 0,
        )?;
        let row = &f["files"][path];
        keys(
            row,
            &["sha256", "bytes", "device", "inode", "mode", "uid", "gid"],
        )?;
        digest(&row["sha256"])?;
        for k in ["bytes", "device", "inode", "mode", "uid", "gid"] {
            num(&row[k], matches!(k, "bytes" | "device" | "inode"))?;
        }
        need(
            row["sha256"] == p["sha256"]
                && row["bytes"] == p["bytes"]
                && row["mode"] == 0o444
                && row["uid"] == 0
                && row["gid"] == 0,
        )?;
    }
    need(m["files"][exe]["sha256"] == h)?;
    Ok((m, f))
}
pub(super) fn derive(
    raw: &[u8],
    report: &Value,
    r: &ObservedResponse,
    e: &ClientEnrollment,
) -> Result<Value, LabError> {
    let package = if r.findings.service_package.status == FindingStatus::Matched {
        Some(package(r, e)?)
    } else {
        None
    };
    let worker_units = match &package {
        Some((m, _)) if m["profile"] == "fixed_policy_worker_service_release_v1" => &POLICY_UNITS,
        _ => &LEGACY_UNITS,
    };
    let s = component(raw, report, r, worker_units)?;
    let mut join = json!({"status":"unavailable","worker_manifest_sha256":null,"worker_files_sha256":null,"unit_checks":[],"socket_group_matches":null});
    if let Some((m, f)) = package {
        let mut checks = Vec::new();
        for unit in [worker_units.socket, worker_units.template, SLICE] {
            let path = format!("/etc/systemd/system/{unit}");
            let item = &s["unit_files"][unit];
            let raw = bytes(&item["body_base64"], 8192, false)?;
            let held = &item["stamp"];
            let p = &m["files"][&path];
            let row = &f["files"][&path];
            let sha = sagrada_lab::sha256(&raw);
            checks.push(json!({"unit":unit,"body_sha256":sha,"body_bytes":raw.len(),"manifest_matches":p["sha256"]==sha&&p["bytes"]==raw.len() as u64,
                "measured_file_matches":row["sha256"]==sha&&row["bytes"]==raw.len() as u64&&["device","inode","bytes","uid","gid"].iter().all(|k|held[*k]==row[*k])
                    &&num(&held["mode"],false)?&0o7777==num(&row["mode"],false)?}));
        }
        let socket = match s["manager_properties_first"].get(worker_units.socket) {
            Some(v) => properties(v, worker_units.socket, worker_units)?,
            None => BTreeMap::new(),
        };
        let group = s["socket"]["gid"] == m["daemon_gid"]
            && is(
                &socket,
                "SocketGroup",
                &num(&m["daemon_gid"], false)?.to_string(),
            );
        let matched = group
            && checks
                .iter()
                .all(|v| v["manifest_matches"] == true && v["measured_file_matches"] == true);
        join = json!({"status":if matched{"matched"}else{"mismatch"},"worker_manifest_sha256":r.originals["worker_manifest"].sha256,
            "worker_files_sha256":r.originals["worker_files"].sha256,"unit_checks":checks,"socket_group_matches":group});
    } else {
        need(
            !r.originals.contains_key("worker_manifest")
                && !r.originals.contains_key("worker_files"),
        )?;
    }
    Ok(
        json!({"schema_version":1,"profile":"fixed_tiny_worker_service_joined_inspection_v1","component":report,"package_join":join,
        "dispatch_authority":false,"capacity_reserved":false,"operationally_qualified":false}),
    )
}

#[cfg(test)]
mod worker_units_tests {
    use super::*;

    #[test]
    fn service_evidence_cannot_cross_worker_unit_profiles() {
        for (selected, other) in [(&POLICY_UNITS, &LEGACY_UNITS), (&LEGACY_UNITS, &POLICY_UNITS)] {
            assert_eq!(kind(selected.socket, selected).unwrap(), "socket");
            assert!(kind(other.socket, selected).is_err());
            let unit = format!("{}1.service", selected.prefix);
            assert!(instance(&unit, selected));
            assert!(!instance(&unit, other));
        }
    }
}
