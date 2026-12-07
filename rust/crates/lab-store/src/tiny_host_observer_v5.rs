//! Resource-original rederivation. Pure retained consistency, never authority.
use super::*;
use serde_json::{json, Value};
#[path = "tiny_host_observer_v5_parse.rs"]
mod parsers;
use parsers::*;
pub(super) const ROLES: [&str; 2] = ["host_resources_original", "host_resources_inspection"];
fn bad() -> LabError {
    LabError::Invalid("collector5 resource original or derivation differs".into())
}
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn keys(v: &Value, expected: &[&str]) -> Result<(), LabError> {
    let m = v.as_object().ok_or_else(bad)?;
    need(m.len() == expected.len() && expected.iter().all(|k| m.contains_key(*k)))
}
fn text(v: &Value) -> Result<&str, LabError> {
    v.as_str().ok_or_else(bad)
}
fn num(v: &Value, positive: bool) -> Result<u64, LabError> {
    let n = v.as_u64().ok_or_else(bad)?;
    need(!positive || n > 0)?;
    Ok(n)
}
fn bytes(v: &Value, max: usize) -> Result<Vec<u8>, LabError> {
    let s = text(v)?;
    need(s.len() <= max.div_ceil(3) * 4)?;
    let b = STANDARD.decode(s).map_err(|_| bad())?;
    need(!b.is_empty() && b.len() <= max && STANDARD.encode(&b) == s)?;
    Ok(b)
}
fn ascii(v: &Value, max: usize) -> Result<String, LabError> {
    let b = bytes(v, max)?;
    need(b.is_ascii())?;
    String::from_utf8(b).map_err(|_| bad())
}
fn decode(raw: &[u8]) -> Result<Value, LabError> {
    need(!raw.is_empty() && raw.len() <= 32768)?;
    let v = lab_core::decode_record_json(raw)?;
    need(canonical(&v)? == raw)?;
    Ok(v)
}
fn original(r: &ObservedResponse, role: &str) -> Result<Vec<u8>, LabError> {
    let o = r.originals.get(role).ok_or_else(bad)?;
    let b = bytes(&json!(o.body_base64), 32768)?;
    need(o.bytes == b.len() as u64 && o.sha256 == sagrada_lab::sha256(&b))?;
    Ok(b)
}
fn location(v: &Value) -> Result<(), LabError> {
    keys(v, &["device", "inode"])?;
    num(&v["device"], true)?;
    num(&v["inode"], true)?;
    Ok(())
}
pub(super) fn metadata(v: &Value, kind: u64) -> Result<(), LabError> {
    keys(
        v,
        &[
            "device", "inode", "mode", "uid", "gid", "links", "bytes", "mtime_ns", "ctime_ns",
        ],
    )?;
    for (k, x) in v.as_object().ok_or_else(bad)? {
        num(x, matches!(k.as_str(), "device" | "inode" | "links"))?;
    }
    need(num(&v["mode"], false)? & 0o170000 == kind)
}
pub(super) fn manager(v: &Value) -> Result<(), LabError> {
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
    metadata(&v["socket"], 0o140000)?;
    let mut expected = vec![];
    expected.extend(1i32.to_ne_bytes());
    expected.extend(0u32.to_ne_bytes());
    expected.extend(0u32.to_ne_bytes());
    need(
        v["socket"]["uid"] == 0
            && v["pid"] == 1
            && v["uid"] == 0
            && v["gid"] == 0
            && bytes(&v["credentials_base64"], 12)? == expected
            && ascii(&v["comm_base64"], 32)?.trim() == "systemd",
    )
}
fn extract(v: &Value, fields: &[&str], kind: &str) -> Result<String, LabError> {
    keys(
        v,
        &[
            "source_kind",
            "selected_lines_base64",
            "complete_read_bytes",
            "complete_read_sha256",
            "omitted_fields",
            "complete_file_bytes_retained",
        ],
    )?;
    need(v["source_kind"] == kind && v["complete_file_bytes_retained"] == false)?;
    lab_core::validate_digest(text(&v["complete_read_sha256"])?)?;
    let raw = ascii(&v["selected_lines_base64"], 16384)?;
    let count = num(&v["complete_read_bytes"], true)?;
    need(count >= raw.len() as u64 && count <= 16384)?;
    let mut seen = BTreeSet::new();
    for line in raw.lines() {
        let (k, _) = line.split_once(':').ok_or_else(bad)?;
        need(fields.contains(&k) && seen.insert(k))?;
    }
    need(seen == fields.iter().copied().collect())?;
    let omitted = v["omitted_fields"].as_array().ok_or_else(bad)?;
    need(omitted.len() <= 512)?;
    let mut unique = BTreeSet::new();
    for n in omitted {
        let n = text(n)?;
        need(field_name(n) && !seen.contains(n) && unique.insert(n))?;
    }
    if omitted.is_empty() {
        need(
            count == raw.len() as u64
                && v["complete_read_sha256"] == sagrada_lab::sha256(raw.as_bytes()),
        )?;
    } else {
        need(count > raw.len() as u64)?;
    }
    Ok(raw)
}
fn host(v: &Value) -> Result<Value, LabError> {
    keys(v, &["online_base64", "boot_id_base64", "meminfo"])?;
    let boot = ascii(&v["boot_id_base64"], 64)?.trim().to_owned();
    need(uuid(&boot))?;
    let raw = extract(&v["meminfo"], &MEMORY, "proc_meminfo_selected_lines_v1")?;
    let mut memory = BTreeMap::new();
    for line in raw.lines() {
        let (k, val) = line.split_once(':').ok_or_else(bad)?;
        let vals: Vec<_> = val.split_whitespace().collect();
        need(vals.len() == 2 && vals[1] == "kB")?;
        memory.insert(
            k,
            decimal(vals[0], u64::MAX)?
                .checked_mul(1024)
                .ok_or_else(bad)?,
        );
    }
    need(
        memory["MemTotal"] > 0
            && memory["MemAvailable"] <= memory["MemTotal"]
            && memory["SwapFree"] <= memory["SwapTotal"],
    )?;
    Ok(
        json!({"memory":memory,"online_cpu_ids":cpus(&ascii(&v["online_base64"],4096)?)?,"boot_id":boot}),
    )
}
fn resets(v: &Value) -> Result<bool, LabError> {
    if v.is_null() {
        return Ok(false);
    }
    keys(v, &RESET)?;
    for leaf in RESET {
        let row = &v[leaf];
        keys(row, &["metadata", "body_base64", "sha256"])?;
        let m = &row["metadata"];
        metadata(m, 0o100000)?;
        need(
            m["uid"] == 0
                && m["gid"] == 0
                && m["links"] == 1
                && num(&m["mode"], false)? & 0o022 == 0,
        )?;
        let raw = bytes(&row["body_base64"], 4096)?;
        let field = &leaf[3..leaf.len() - 5];
        let expected=format!("# This is a drop-in unit file extension, created via \"systemctl set-property\"\n# or an equivalent operation. Do not edit.\n[Service]\n{field}=\n\n");
        need(
            raw == expected.as_bytes()
                && m["bytes"] == raw.len() as u64
                && row["sha256"] == sagrada_lab::sha256(&raw),
        )?;
    }
    Ok(true)
}
fn process(v: &Value, p: &BTreeMap<String, String>) -> Result<Value, LabError> {
    keys(v, &["identity", "first", "last"])?;
    let id = &v["identity"];
    keys(
        id,
        &[
            "pid",
            "start_ticks",
            "cgroup",
            "privileges",
            "main_thread_allowed_cpu_ids",
            "invocation_id",
            "executable",
            "namespaces",
        ],
    )?;
    let pid = num(&id["pid"], true)?;
    let group = text(&id["cgroup"])?;
    let inv = text(&id["invocation_id"])?;
    need(
        pid > 1
            && pid <= i32::MAX as u64
            && p["MainPID"] == pid.to_string()
            && p["ExecMainPID"] == pid.to_string()
            && p["ControlGroup"] == group
            && p["InvocationID"] == inv
            && inv.len() == 32
            && inv != "0".repeat(32)
            && inv
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
    )?;
    metadata(&id["executable"], 0o100000)?;
    keys(&id["namespaces"], &["pid", "mnt", "net", "cgroup"])?;
    for x in id["namespaces"].as_object().ok_or_else(bad)?.values() {
        location(x)?;
    }
    for phase in ["first", "last"] {
        let row = &v[phase];
        keys(row, &["stat_base64", "cgroup_base64", "status"])?;
        let stat = ascii(&row["stat_base64"], 16384)?;
        let (prefix, tail) = stat.rsplit_once(')').ok_or_else(bad)?;
        need(prefix.starts_with(&format!("{pid} (")))?;
        let tail: Vec<_> = tail.split_whitespace().collect();
        need(tail.len() >= 20)?;
        let ticks = decimal(tail[19], u64::MAX)?;
        need(
            ticks > 0
                && id["start_ticks"] == ticks
                && ascii(&row["cgroup_base64"], 16384)? == format!("0::{group}\n"),
        )?;
        let status = extract(&row["status"], &STATUS, "proc_status_selected_lines_v1")?;
        let fields: BTreeMap<_, _> = status.lines().map(|l| l.split_once(':').unwrap()).collect();
        let mut privileges = serde_json::Map::new();
        for name in PRIVILEGES {
            let vals: Vec<_> = fields[name].split_whitespace().collect();
            let value = match name {
                "Uid" | "Gid" => {
                    need(vals.len() == 4)?;
                    json!(vals
                        .iter()
                        .map(|x| decimal(x, u32::MAX as u64))
                        .collect::<Result<Vec<_>, _>>()?)
                }
                "NSpid" => {
                    need(!vals.is_empty() && vals.len() <= 32)?;
                    let ns = vals
                        .iter()
                        .map(|x| decimal(x, i32::MAX as u64))
                        .collect::<Result<Vec<_>, _>>()?;
                    need(ns[0] == pid)?;
                    json!(ns)
                }
                "NoNewPrivs" => {
                    need(vals == ["0"] || vals == ["1"])?;
                    json!(decimal(vals[0], 1)?)
                }
                _ => {
                    need(
                        vals.len() == 1
                            && vals[0].len() == 16
                            && vals[0].bytes().all(|c| c.is_ascii_hexdigit()),
                    )?;
                    json!(vals[0].to_lowercase())
                }
            };
            privileges.insert(name.into(), value);
        }
        need(
            id["privileges"] == Value::Object(privileges)
                && id["main_thread_allowed_cpu_ids"] == json!(cpus(fields["Cpus_allowed_list"])?),
        )?;
    }
    Ok(id.clone())
}
fn kernel(v: &Value, root: bool) -> Result<Value, LabError> {
    keys(v, &["location", "originals"])?;
    location(&v["location"])?;
    keys(&v["originals"], &KERNEL)?;
    let mut values = serde_json::Map::new();
    let mut absent = vec![];
    let mut missing = vec![];
    for name in KERNEL {
        let item = &v["originals"][name];
        if item.is_null() {
            absent.push(name);
            if !root && REQUIRED.contains(&name) {
                missing.push(name);
            }
            values.insert(name.into(), Value::Null);
            continue;
        }
        let raw = ascii(item, 4096)?;
        let s = raw.trim();
        let value = match name {
            "cpuset.cpus.effective" => json!(cpus(s)?),
            "cpu.max" => {
                let a: Vec<_> = s.split_whitespace().collect();
                need(a.len() == 2)?;
                let period = decimal(a[1], u64::MAX)?;
                let quota = if a[0] == "max" {
                    None
                } else {
                    Some(decimal(a[0], u64::MAX)?)
                };
                need(period > 0 && quota != Some(0))?;
                json!({"quota":quota,"period":period})
            }
            n if n.ends_with(".events") || n == "cpu.stat" => {
                let mut counters = BTreeMap::new();
                for line in s.lines() {
                    let a: Vec<_> = line.split_whitespace().collect();
                    need(
                        a.len() == 2
                            && !a[0].is_empty()
                            && (a[0].bytes().all(|c| c.is_ascii_lowercase() || c == b'_')
                                || (n == "cpu.stat" && a[0] == "core_sched.force_idle_usec")),
                    )?;
                    need(counters.insert(a[0], decimal(a[1], u64::MAX)?).is_none())?;
                }
                need(!counters.is_empty())?;
                json!(counters)
            }
            _ => {
                if s == "max" && LIMITS.contains(&name) {
                    Value::Null
                } else {
                    json!(decimal(s, u64::MAX)?)
                }
            }
        };
        values.insert(name.into(), value);
    }
    absent.sort();
    missing.sort();
    Ok(
        json!({"location":v["location"],"values":values,"missing_required_fields":missing,"absent_files":absent}),
    )
}
fn derived(raw: &[u8], p: &Value, r: &ObservedResponse) -> Result<Value, LabError> {
    let s = decode(raw)?;
    keys(
        &s,
        &[
            "schema_version",
            "profile",
            "manager_first",
            "manager_last",
            "properties_first",
            "properties_last",
            "docker_network_reset_files_first",
            "docker_network_reset_files_last",
            "host_first",
            "host_last",
            "engine_socket_first",
            "engine_socket_last",
            "processes",
            "cgroups_first",
            "cgroups_last",
            "full_status_and_meminfo_bodies_retained",
        ],
    )?;
    need(
        s["schema_version"] == 1
            && s["profile"] == "fixed_tiny_host_resources_original_v1"
            && s["full_status_and_meminfo_bodies_retained"] == false,
    )?;
    manager(&s["manager_first"])?;
    need(s["manager_first"] == s["manager_last"])?;
    let mut props = vec![];
    for phase in ["properties_first", "properties_last"] {
        keys(&s[phase], &["exit_code", "body_base64"])?;
        need(matches!(s[phase]["exit_code"].as_u64(), Some(0 | 1)))?;
        props.push(properties(&ascii(&s[phase]["body_base64"], 16384)?)?);
    }
    need(
        props[0] == props[1]
            && s["properties_first"]["exit_code"] == s["properties_last"]["exit_code"],
    )?;
    let reset = resets(&s["docker_network_reset_files_first"])?;
    resets(&s["docker_network_reset_files_last"])?;
    need(s["docker_network_reset_files_first"] == s["docker_network_reset_files_last"])?;
    let mut states = BTreeMap::new();
    for (role, unit) in UNITS {
        states.insert(role, state(unit, &props[0][unit], false));
    }
    need(reset == (states["docker"] == "network_reset_custody_required"))?;
    if reset {
        states.insert(
            "docker",
            state("docker.service", &props[0]["docker.service"], true),
        );
    }
    let running: Vec<_> = UNITS
        .iter()
        .filter(|(role, _)| states[role] == "running")
        .map(|(role, _)| *role)
        .collect();
    keys(&s["processes"], &running)?;
    let mut processes = BTreeMap::new();
    let mut paths = BTreeSet::from(["/".to_string()]);
    for (role, unit) in UNITS {
        if running.contains(&role) {
            let id = process(&s["processes"][role], &props[0][unit])?;
            paths.extend(ancestors(text(&id["cgroup"])?)?);
            processes.insert(role, id);
        }
    }
    let pathrefs: Vec<_> = paths.iter().map(String::as_str).collect();
    keys(&s["cgroups_first"], &pathrefs)?;
    keys(&s["cgroups_last"], &pathrefs)?;
    let mut groups = BTreeMap::new();
    for path in &paths {
        let a = kernel(&s["cgroups_first"][path], path == "/")?;
        let b = kernel(&s["cgroups_last"][path], path == "/")?;
        need(
            a["location"] == b["location"]
                && a["absent_files"] == b["absent_files"]
                && LIMITS.iter().all(|k| a["values"][*k] == b["values"][*k]),
        )?;
        groups.insert(path.clone(), b);
    }
    let first = host(&s["host_first"])?;
    let last = host(&s["host_last"])?;
    need(
        first["boot_id"] == last["boot_id"]
            && first["online_cpu_ids"] == last["online_cpu_ids"]
            && first["memory"]["MemTotal"] == last["memory"]["MemTotal"]
            && last["boot_id"] == r.boot_id,
    )?;
    let socket = &s["engine_socket_first"];
    need(*socket == s["engine_socket_last"])?;
    if !socket.is_null() {
        metadata(socket, 0o140000)?;
        need(socket["uid"] == 0)?;
    }
    let mut roles = serde_json::Map::new();
    let mut missing = vec![];
    for (role, unit) in UNITS {
        let id = processes.get(role);
        let ancestors = if let Some(id) = id {
            ancestors(text(&id["cgroup"])?)?
        } else {
            vec![]
        };
        let constraints = if let Some(id) = id {
            bounds(
                &ancestors,
                &groups,
                &last["online_cpu_ids"],
                &id["main_thread_allowed_cpu_ids"],
            )?
        } else {
            Value::Null
        };
        roles.insert(role.into(),json!({"unit":unit,"state":states[role],"process":id,"ancestors":ancestors,"sampled_constraints":constraints}));
        if states[role] != "running"
            && !(role == "administrative_competitor"
                && ["not_installed", "not_running"].contains(&states[role]))
        {
            missing.push(format!("{role}:{}", states[role]));
        }
    }
    for (path, v) in &groups {
        for k in v["missing_required_fields"].as_array().ok_or_else(bad)? {
            missing.push(format!("cgroup:{path}:{}", text(k)?));
        }
    }
    let a = num(&p["started_monotonic_ns"], true)?;
    let b = num(&p["completed_monotonic_ns"], true)?;
    need(r.started_monotonic_ns <= a && a <= b && b <= r.completed_monotonic_ns)?;
    Ok(
        json!({"schema_version":1,"profile":"fixed_tiny_host_resources_inspection_v1","status":if missing.is_empty(){"observed"}else{"partial"},"missing_selected_measurements":missing,"roles":roles,"host_first":first,"host_last":last,"cgroups":groups,"docker_empty_network_resets_verified":reset,"network_isolation_verified":false,"engine_socket":socket,"engine_endpoint_owner_joined":false,"selected_process_images_verified":false,"full_status_and_meminfo_bodies_retained":false,"unknown_scope":UNKNOWN,"complete_competing_scope_verified":false,"dispatch_authority":false,"capacity_reserved":false,"operationally_qualified":false,"started_monotonic_ns":a,"completed_monotonic_ns":b,"source_body_sha256":sagrada_lab::sha256(raw),"source_body_bytes":raw.len()}),
    )
}
pub(super) fn validate(r: &ObservedResponse, e: &ClientEnrollment) -> Result<(), LabError> {
    let f = r.findings.host_resources.as_ref().ok_or_else(bad)?;
    let roles: Vec<_> = f.original_roles.iter().map(String::as_str).collect();
    if roles.is_empty() {
        need(matches!(
            (&f.status, f.code.as_str()),
            (
                FindingStatus::Unavailable,
                "host_resources_observation_unavailable" | "host_resources_original_exceeds_bound"
            ) | (
                FindingStatus::Mismatch,
                "host_resources_observation_refused"
            )
        ))?;
        need(ROLES.iter().all(|k| !r.originals.contains_key(*k)))?;
    } else {
        need(roles == ROLES)?;
        let raw = original(r, ROLES[0])?;
        let report = decode(&original(r, ROLES[1])?)?;
        let expected = derived(&raw, &report, r)?;
        need(report == expected)?;
        let observed = report["status"] == "observed";
        need(
            f.status
                == if observed {
                    FindingStatus::Matched
                } else {
                    FindingStatus::Unavailable
                }
                && f.code
                    == if observed {
                        "host_resources_observed"
                    } else {
                        "host_resources_partial"
                    },
        )?;
    }
    // Remove only the declared addition. Outer decoding and role allowlists have
    // already rejected all unknown fields. Existing v4 semantics remain unchanged.
    let mut value = serde_json::to_value(r).map_err(|_| bad())?;
    value["findings"]
        .as_object_mut()
        .ok_or_else(bad)?
        .remove("host_resources");
    for role in ROLES {
        value["originals"]
            .as_object_mut()
            .ok_or_else(bad)?
            .remove(role);
    }
    let filtered: ObservedResponse = serde_json::from_value(value).map_err(|_| bad())?;
    super::collector_v4::validate(&filtered, e)
}
