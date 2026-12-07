use super::*;
pub(super) const UNITS: [(&str, &str); 4] = [
    ("docker", "docker.service"),
    ("containerd", "containerd.service"),
    ("coordinator", "research-lab-episode.service"),
    (
        "administrative_competitor",
        "research-lab-administrative-control-2894-01.service",
    ),
];
pub(super) const FIELDS: [&str; 21] = [
    "Id",
    "Names",
    "LoadState",
    "ActiveState",
    "SubState",
    "MainPID",
    "ExecMainPID",
    "ControlPID",
    "ControlGroup",
    "InvocationID",
    "FragmentPath",
    "DropInPaths",
    "NeedDaemonReload",
    "Transient",
    "CPUQuotaPerSecUSec",
    "MemoryMax",
    "MemoryHigh",
    "MemorySwapMax",
    "TasksMax",
    "IPAddressAllow",
    "IPAddressDeny",
];
pub(super) const KERNEL: [&str; 11] = [
    "cpu.max",
    "cpu.stat",
    "cpuset.cpus.effective",
    "memory.max",
    "memory.high",
    "memory.swap.max",
    "memory.current",
    "memory.events",
    "pids.max",
    "pids.current",
    "pids.events",
];
pub(super) const LIMITS: [&str; 6] = [
    "cpu.max",
    "cpuset.cpus.effective",
    "memory.max",
    "memory.high",
    "memory.swap.max",
    "pids.max",
];
pub(super) const REQUIRED: [&str; 6] = [
    "cpu.max",
    "memory.max",
    "memory.swap.max",
    "memory.current",
    "pids.max",
    "pids.current",
];
pub(super) const PRIVILEGES: [&str; 9] = [
    "Uid",
    "Gid",
    "NSpid",
    "NoNewPrivs",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
];
pub(super) const STATUS: [&str; 10] = [
    "Uid",
    "Gid",
    "NSpid",
    "NoNewPrivs",
    "CapInh",
    "CapPrm",
    "CapEff",
    "CapBnd",
    "CapAmb",
    "Cpus_allowed_list",
];
pub(super) const MEMORY: [&str; 4] = ["MemTotal", "MemAvailable", "SwapTotal", "SwapFree"];
pub(super) const RESET: [&str; 2] = ["50-IPAddressAllow.conf", "50-IPAddressDeny.conf"];
pub(super) const UNKNOWN: [&str; 7] = [
    "container_inventory_and_created_worker_limits",
    "engine_storage_roots_and_writer_growth",
    "other_processes_services_and_competing_actors",
    "backup_snapshot_and_upload_scope",
    "authorized_operating_window_and_start_count",
    "future_headroom_or_reserved_capacity",
    "other_thread_affinity_and_instantaneous_cpu_availability",
];
pub(super) fn decimal(s: &str, max: u64) -> Result<u64, LabError> {
    need(
        !s.is_empty()
            && s.len() <= 20
            && s.bytes().all(|c| c.is_ascii_digit())
            && (s == "0" || !s.starts_with('0')),
    )?;
    let n = s.parse().map_err(|_| bad())?;
    need(n <= max)?;
    Ok(n)
}
pub(super) fn field_name(s: &str) -> bool {
    !s.is_empty()
        && s.as_bytes()[0].is_ascii_alphabetic()
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || b"_()".contains(&c))
}
pub(super) fn uuid(s: &str) -> bool {
    s.len() == 36
        && s.bytes().enumerate().all(|(i, c)| {
            if [8, 13, 18, 23].contains(&i) {
                c == b'-'
            } else {
                c.is_ascii_digit() || (b'a'..=b'f').contains(&c)
            }
        })
}
pub(super) fn cpus(s: &str) -> Result<Vec<u64>, LabError> {
    need(!s.is_empty() && s.len() <= 4096)?;
    let mut result = BTreeSet::new();
    for item in s.trim().split(',') {
        let parts: Vec<_> = item.split('-').collect();
        need(parts.len() == 1 || parts.len() == 2)?;
        let a = decimal(parts[0], 1048575)?;
        let b = if parts.len() == 2 {
            decimal(parts[1], 1048575)?
        } else {
            a
        };
        need(a <= b && b - a < 4096 && result.len() as u64 + b - a + 1 <= 4096)?;
        for cpu in a..=b {
            need(result.insert(cpu))?;
        }
    }
    Ok(result.into_iter().collect())
}
pub(super) fn properties(s: &str) -> Result<BTreeMap<String, BTreeMap<String, String>>, LabError> {
    let mut units = BTreeMap::new();
    let mut block = BTreeMap::new();
    let finish = |block: &mut BTreeMap<String, String>,
                  units: &mut BTreeMap<String, BTreeMap<String, String>>|
     -> Result<(), LabError> {
        if block.is_empty() {
            return Ok(());
        }
        need(block.len() == FIELDS.len() && FIELDS.iter().all(|k| block.contains_key(*k)))?;
        let unit = block.get("Id").ok_or_else(bad)?.clone();
        need(UNITS.iter().any(|(_, u)| *u == unit) && !units.contains_key(&unit))?;
        units.insert(unit, std::mem::take(block));
        Ok(())
    };
    for line in s.lines() {
        if line.is_empty() {
            finish(&mut block, &mut units)?;
            continue;
        }
        let (k, v) = line.split_once('=').ok_or_else(bad)?;
        need(
            FIELDS.contains(&k)
                && v.bytes().all(|c| (32..=126).contains(&c) || c == b'\t')
                && block.insert(k.into(), v.into()).is_none(),
        )?;
    }
    finish(&mut block, &mut units)?;
    need(units.len() == 4)?;
    Ok(units)
}
pub(super) fn state<'a>(unit: &str, p: &BTreeMap<String, String>, verified: bool) -> &'a str {
    let state = (
        p["LoadState"].as_str(),
        p["ActiveState"].as_str(),
        p["SubState"].as_str(),
    );
    if state == ("not-found", "inactive", "dead") && p["MainPID"] == "0" {
        return "not_installed";
    }
    if state == ("loaded", "inactive", "dead") && p["MainPID"] == "0" {
        return "not_running";
    }
    if state != ("loaded", "active", "running") {
        return "unqualified_manager_state";
    }
    if p["Names"] != unit
        || p["ControlGroup"] != format!("/system.slice/{unit}")
        || p["ControlPID"] != "0"
        || p["NeedDaemonReload"] != "no"
        || p["Transient"] != "no"
    {
        return "unsupported_manager_selection";
    }
    if !p["DropInPaths"].is_empty() {
        let expected = RESET
            .iter()
            .map(|x| format!("/run/systemd/system.control/docker.service.d/{x}"))
            .collect::<Vec<_>>()
            .join(" ");
        if unit != "docker.service"
            || p["DropInPaths"] != expected
            || !p["IPAddressAllow"].is_empty()
            || !p["IPAddressDeny"].is_empty()
        {
            return "unsupported_manager_selection";
        }
        if !verified {
            return "network_reset_custody_required";
        }
    }
    "running"
}
pub(super) fn ancestors(group: &str) -> Result<Vec<String>, LabError> {
    need(
        UNITS
            .iter()
            .any(|(_, u)| group == format!("/system.slice/{u}")),
    )?;
    Ok(vec!["/".into(), "/system.slice".into(), group.into()])
}
fn ids(v: &Value) -> Result<BTreeSet<u64>, LabError> {
    v.as_array()
        .ok_or_else(bad)?
        .iter()
        .map(|x| num(x, false))
        .collect()
}
pub(super) fn bounds(
    paths: &[String],
    groups: &BTreeMap<String, Value>,
    online: &Value,
    allowed: &Value,
) -> Result<Value, LabError> {
    let mut memory = vec![];
    let mut quota: Option<(u64, u64)> = None;
    let mut cpus = ids(online)?;
    let mut missing = vec![];
    let (mut mc, mut qc, mut cc) = (true, true, true);
    for path in paths {
        let row = &groups[path];
        let vals = &row["values"];
        for k in row["missing_required_fields"].as_array().ok_or_else(bad)? {
            missing.push(format!("{path}:{}", text(k)?));
        }
        let absent: BTreeSet<_> = if path != "/" {
            row["absent_files"]
                .as_array()
                .ok_or_else(bad)?
                .iter()
                .map(text)
                .collect::<Result<_, _>>()?
        } else {
            BTreeSet::new()
        };
        mc &= !absent.contains("memory.max") && !absent.contains("memory.current");
        qc &= !absent.contains("cpu.max");
        cc &= !absent.contains("cpuset.cpus.effective");
        if !vals["memory.max"].is_null() && !vals["memory.current"].is_null() {
            memory.push(
                num(&vals["memory.max"], false)?
                    .saturating_sub(num(&vals["memory.current"], false)?),
            );
        }
        let q = &vals["cpu.max"];
        if !q.is_null() && !q["quota"].is_null() {
            let a = num(&q["quota"], true)?;
            let b = num(&q["period"], true)?;
            if quota.is_none_or(|(x, y)| (a as u128) * (y as u128) < (x as u128) * (b as u128)) {
                quota = Some((a, b));
            }
        }
        if !vals["cpuset.cpus.effective"].is_null() {
            let selected = ids(&vals["cpuset.cpus.effective"])?;
            cpus = cpus.intersection(&selected).copied().collect();
        }
    }
    missing.sort();
    let cpu: Vec<_> = cpus.iter().copied().collect();
    let allowed = ids(allowed)?;
    let thread: Vec<_> = cpus.intersection(&allowed).copied().collect();
    Ok(
        json!({"sampled_memory_limit_headroom_bytes":if mc{memory.into_iter().min()}else{None},"memory_hierarchy_complete":mc,"cpu_quota_hierarchy_complete":qc,"cpuset_hierarchy_complete":cc,"tightest_cpu_quota":if qc{quota.map(|(quota,period)|json!({"quota":quota,"period":period}))}else{None},"online_cgroup_cpu_ids":if cc{Some(cpu)}else{None},"main_thread_online_cgroup_cpu_ids":if cc{Some(thread)}else{None},"missing_required_fields":missing,"capacity_reserved":false}),
    )
}
