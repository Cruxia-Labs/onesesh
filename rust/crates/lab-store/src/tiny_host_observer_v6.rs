//! Independent Docker endpoint relation derivation, after v5 original replay.
//! Pure retained consistency; no custody, authority, callbacks or new deadlines.
use super::*;
use serde_json::{json, Value};
pub(super) const ROLES: [&str; 2] = ["docker_endpoint_original", "docker_endpoint_inspection"];
const SOCKET: &str = "docker.socket";
const SERVICE: &str = "docker.service";
const COMMON: [&str; 10] = [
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
];
fn bad() -> LabError {
    LabError::Invalid("collector6 endpoint original or derivation differs".into())
}
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(bad())
    }
}
fn text(v: &Value) -> Result<&str, LabError> {
    v.as_str().ok_or_else(bad)
}
fn num(v: &Value) -> Result<u64, LabError> {
    v.as_u64().ok_or_else(bad)
}
fn keys(v: &Value, names: &[&str]) -> Result<(), LabError> {
    let m = v.as_object().ok_or_else(bad)?;
    need(m.len() == names.len() && names.iter().all(|n| m.contains_key(*n)))
}
fn decode(raw: &[u8]) -> Result<Value, LabError> {
    need(!raw.is_empty() && raw.len() <= 32768)?;
    let v = lab_core::decode_record_json(raw)?;
    need(canonical(&v)? == raw)?;
    Ok(v)
}
fn original(r: &ObservedResponse, name: &str) -> Result<Vec<u8>, LabError> {
    let p = r.originals.get(name).ok_or_else(bad)?;
    need(p.body_base64.len() <= 43692)?;
    let b = STANDARD.decode(&p.body_base64).map_err(|_| bad())?;
    need(
        !b.is_empty()
            && b.len() <= 32768
            && b.len() as u64 == p.bytes
            && sagrada_lab::sha256(&b) == p.sha256
            && STANDARD.encode(&b) == p.body_base64,
    )?;
    Ok(b)
}
fn properties(encoded: &Value, unit: &str) -> Result<BTreeMap<String, String>, LabError> {
    let extra: &[&str] = match unit {
        SOCKET => &[
            "Listen",
            "Accept",
            "Triggers",
            "SocketUser",
            "SocketGroup",
            "SocketMode",
        ],
        SERVICE => &[
            "MainPID",
            "ExecMainPID",
            "ControlPID",
            "ControlGroup",
            "InvocationID",
            "TriggeredBy",
            "ExecStart",
        ],
        _ => return Err(bad()),
    };
    let s = text(encoded)?;
    need(s.len() <= 10924)?;
    let raw = STANDARD.decode(s).map_err(|_| bad())?;
    need(!raw.is_empty() && raw.len() <= 8192 && raw.is_ascii() && STANDARD.encode(&raw) == s)?;
    let raw = String::from_utf8(raw).map_err(|_| bad())?;
    let mut out = BTreeMap::new();
    for line in raw.lines() {
        let (k, v) = line.split_once('=').ok_or_else(bad)?;
        need(
            (COMMON.contains(&k) || extra.contains(&k))
                && v.bytes().all(|b| (32..=126).contains(&b) || b == b'\t')
                && out.insert(k.into(), v.into()).is_none(),
        )?;
    }
    need(
        out.len() == COMMON.len() + extra.len()
            && COMMON.iter().chain(extra).all(|k| out.contains_key(*k)),
    )?;
    Ok(out)
}
fn same_socket(a: &Value, b: &Value) -> Result<(), LabError> {
    for k in ["device", "inode", "mode", "uid", "gid", "ctime_ns"] {
        need(num(&a[k])? == num(&b[k])?)?;
    }
    need(
        num(&a["device"])? > 0
            && num(&a["inode"])? > 0
            && num(&a["mode"])? & 0o170000 == 0o140000
            && a["uid"] == 0
            && num(&a["mode"])? & 2 == 0,
    )
}
fn derive(raw: &[u8], r: &ObservedResponse, version: u64) -> Result<Value, LabError> {
    need(matches!(version, 1 | 2))?;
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
            "boot_id",
            "socket_first",
            "socket_last",
            "image_original_sha256",
            "resources_original_sha256",
            "started_monotonic_ns",
            "completed_monotonic_ns",
        ],
    )?;
    need(s["schema_version"] == 1 && s["profile"] == "fixed_docker_endpoint_relation_original_v1")?;
    super::collector_v5::manager(&s["manager_first"])?;
    need(s["manager_first"] == s["manager_last"])?;
    for phase in ["socket_first", "socket_last"] {
        super::collector_v5::metadata(&s[phase], 0o140000)?;
    }
    let mut first = BTreeMap::new();
    let mut last = BTreeMap::new();
    for (value, out) in [
        (&s["properties_first"], &mut first),
        (&s["properties_last"], &mut last),
    ] {
        keys(value, &[SOCKET, SERVICE])?;
        for unit in [SOCKET, SERVICE] {
            out.insert(unit, properties(&value[unit], unit)?);
        }
    }
    need(first == last && s["boot_id"] == r.boot_id)?;
    let image = decode(&original(r, "image_inspection")?)?;
    let resources = decode(&original(r, "host_resources_inspection")?)?;
    need(
        resources["host_first"]["boot_id"] == s["boot_id"]
            && resources["host_last"]["boot_id"] == s["boot_id"],
    )?;
    for other in [
        &s["socket_last"],
        &image["socket"],
        &resources["engine_socket"],
    ] {
        same_socket(&s["socket_first"], other)?;
    }
    let a = num(&s["started_monotonic_ns"])?;
    let b = num(&s["completed_monotonic_ns"])?;
    need(a > 0 && a <= b && r.started_monotonic_ns <= a && b <= r.completed_monotonic_ns)?;
    for (report, key) in [
        (&image, "image_original_sha256"),
        (&resources, "resources_original_sha256"),
    ] {
        lab_core::validate_digest(text(&s[key])?)?;
        need(
            a <= num(&report["started_monotonic_ns"])?
                && num(&report["started_monotonic_ns"])? <= num(&report["completed_monotonic_ns"])?
                && num(&report["completed_monotonic_ns"])? <= b
                && report["source_body_sha256"] == s[key],
        )?;
    }
    let mut checks = Vec::new();
    for unit in [SERVICE, SOCKET] {
        let p = &first[unit];
        checks.push((
            format!("{unit}:loaded_identity"),
            p["Id"] == unit
                && p["Names"] == unit
                && p["LoadState"] == "loaded"
                && p["NeedDaemonReload"] == "no"
                && p["Transient"] == "no"
                && p["SourcePath"].is_empty()
                && [
                    format!("/lib/systemd/system/{unit}"),
                    format!("/usr/lib/systemd/system/{unit}"),
                ]
                .contains(&p["FragmentPath"]),
        ));
    }
    let socket = &first[SOCKET];
    let service = &first[SERVICE];
    let pid = service["MainPID"].parse::<u64>().ok();
    let decimal =
        !service["MainPID"].is_empty() && service["MainPID"].bytes().all(|b| b.is_ascii_digit());
    let invocation = &service["InvocationID"];
    let invocation_ok = invocation.len() == 32
        && invocation
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        && invocation != "00000000000000000000000000000000";
    checks.push((
        if version == 1 {
            "socket:listening"
        } else {
            "socket:activation_state"
        }
        .into(),
        socket["ActiveState"] == "active"
            && (socket["SubState"] == "listening"
                || (version == 2 && socket["SubState"] == "running"))
            && socket["Listen"] == "/run/docker.sock (Stream)"
            && socket["Accept"] == "no"
            && socket["Triggers"] == SERVICE
            && ["", "root", "0"].contains(&socket["SocketUser"].as_str())
            && socket["SocketMode"] == "0660"
            && socket["SocketGroup"] == "docker"
            && socket["DropInPaths"].is_empty(),
    ));
    checks.push((
        "service:running".into(),
        service["ActiveState"] == "active"
            && service["SubState"] == "running"
            && service["MainPID"] == service["ExecMainPID"]
            && decimal
            && pid.is_some_and(|p| p > 1 && p <= 2147483647)
            && service["ControlPID"] == "0"
            && service["ControlGroup"] == "/system.slice/docker.service"
            && invocation_ok,
    ));
    checks.push((
        "service:socket_trigger".into(),
        service["TriggeredBy"] == SOCKET,
    ));
    let argv=service["ExecStart"].strip_prefix("{ path=/usr/bin/dockerd ; argv[]=/usr/bin/dockerd -H fd:// --containerd=/run/containerd/containerd.sock ; ignore_errors=no ; ").and_then(|s|s.strip_suffix(" }"));
    checks.push((
        "service:fd_activation_command".into(),
        argv.is_some_and(|s| !s.bytes().any(|c| matches!(c, b'\r' | b'\n' | b'{' | b'}'))),
    ));
    let docker = &resources["roles"]["docker"];
    let process = &docker["process"];
    checks.push((
        "service:resource_process_join".into(),
        docker["state"] == "running"
            && process.is_object()
            && process["pid"].as_u64().map(|v| v.to_string()).as_deref()
                == Some(service["MainPID"].as_str())
            && process["invocation_id"] == service["InvocationID"]
            && process["cgroup"] == service["ControlGroup"],
    ));
    checks.push(("service:dropins".into(),service["DropInPaths"].is_empty()||(service["DropInPaths"]=="/run/systemd/system.control/docker.service.d/50-IPAddressAllow.conf /run/systemd/system.control/docker.service.d/50-IPAddressDeny.conf"&&resources["docker_empty_network_resets_verified"]==true)));
    let peer = &image["peer"];
    checks.push((
        "image:peer_relation".into(),
        decimal
            && peer["uid"] == 0
            && (peer["pid"] == 1 || peer["pid"].as_u64().zip(pid).is_some_and(|(a, b)| a == b)),
    ));
    let missing: Vec<_> = checks
        .iter()
        .filter(|(_, ok)| !*ok)
        .map(|(k, _)| k.clone())
        .collect();
    let all = missing.is_empty();
    let checks: BTreeMap<_, _> = checks.into_iter().collect();
    Ok(
        json!({"schema_version":version,"profile":format!("fixed_docker_endpoint_relation_inspection_v{version}"),"status":if all{"matched"}else{"unresolved"},"checks":checks,"missing_relations":missing,"boot_id":s["boot_id"],"socket":image["socket"],"image_peer":peer,"docker_main_pid":service["MainPID"],"docker_invocation_id":service["InvocationID"],"peer_mode":if peer["pid"]==1{"socket_activation_manager"}else{"selected_service_process"},"manager_socket_service_relation_verified":all,"response_authorship_independently_verified":false,"qualified_engine_access_boundary":false,"dispatch_authority":false,"capacity_reserved":false,"operationally_qualified":false,"started_monotonic_ns":a,"completed_monotonic_ns":b,"source_body_sha256":sagrada_lab::sha256(raw),"source_body_bytes":raw.len()}),
    )
}
pub(super) fn validate(r: &ObservedResponse, e: &ClientEnrollment) -> Result<(), LabError> {
    let mut filtered = serde_json::to_value(r).map_err(|_| bad())?;
    filtered["findings"]
        .as_object_mut()
        .ok_or_else(bad)?
        .remove("docker_endpoint");
    for role in ROLES {
        filtered["originals"]
            .as_object_mut()
            .ok_or_else(bad)?
            .remove(role);
    }
    if r.originals.contains_key("operating_window_inspection") {
        let inner = super::window_inspection_bytes(r, e)?;
        filtered["originals"]["operating_window_inspection"] = json!({"sha256":sagrada_lab::sha256(&inner),"bytes":inner.len(),"body_base64":STANDARD.encode(&inner)});
    }
    let filtered: ObservedResponse = serde_json::from_value(filtered).map_err(|_| bad())?;
    super::collector_v5::validate(&filtered, e)?;
    let f = r.findings.docker_endpoint.as_ref().ok_or_else(bad)?;
    if f.original_roles.is_empty() {
        need(matches!(
            (&f.status, f.code.as_str()),
            (
                FindingStatus::Unavailable,
                "docker_endpoint_observation_unavailable"
                    | "docker_endpoint_original_exceeds_bound"
            ) | (
                FindingStatus::Mismatch,
                "docker_endpoint_observation_refused"
            )
        ))?;
        return need(ROLES.iter().all(|k| !r.originals.contains_key(*k)));
    }
    need(f.original_roles.iter().map(String::as_str).eq(ROLES))?;
    let report = decode(&original(r, ROLES[1])?)?;
    let version = num(&report["schema_version"])?;
    need(
        matches!(version, 1 | 2)
            && report["profile"] == format!("fixed_docker_endpoint_relation_inspection_v{version}"),
    )?;
    let expected = derive(&original(r, ROLES[0])?, r, version)?;
    need(report == expected)?;
    need(if expected["status"] == "matched" {
        f.status == FindingStatus::Matched && f.code == "docker_endpoint_relation_observed"
    } else {
        f.status == FindingStatus::Unavailable && f.code == "docker_endpoint_relation_unresolved"
    })
}
