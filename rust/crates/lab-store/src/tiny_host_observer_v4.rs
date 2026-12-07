//! Collector4 private readiness consistency. No acquisition, freshness or authority.
use super::*;
use serde_json::{json, Value};
#[path = "tiny_host_observer_v4_service.rs"]
pub(super) mod service;
pub(super) const ROLES: [&str; 4] = [
    "image_original",
    "image_inspection",
    "worker_service_original",
    "worker_service_inspection",
];
pub(super) const IMAGE: &str =
    "sha256:affc6950dfad976bac62d3e00adf08e95dd852730932bf5628c0f1d11cdcf857";
const IMAGE_ENV: &str = "ce054b41cee10748f997ef11f82184beee301da422cf88949e240b0e943d5362";
const LIMIT: usize = 32768;
fn bad() -> LabError {
    LabError::Invalid("collector4 readiness original or derivation differs".into())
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
fn digest(v: &Value) -> Result<&str, LabError> {
    let s = text(v)?;
    lab_core::validate_digest(s)?;
    Ok(s)
}
fn bytes(v: &Value, max: usize, empty: bool) -> Result<Vec<u8>, LabError> {
    let s = text(v)?;
    need(s.len() <= max.div_ceil(3) * 4)?;
    let b = STANDARD.decode(s).map_err(|_| bad())?;
    need(b.len() <= max && (empty || !b.is_empty()) && STANDARD.encode(&b) == s)?;
    Ok(b)
}
fn decode(raw: &[u8], canonical_required: bool) -> Result<Value, LabError> {
    need(!raw.is_empty() && raw.len() <= LIMIT)?;
    let v = if canonical_required {
        lab_core::decode_record_json(raw)?
    } else {
        serde_json::from_slice::<ImageJson>(raw)
            .map_err(|_| bad())?
            .0
    };
    if canonical_required {
        need(canonical(&v)? == raw)?;
    }
    Ok(v)
}
fn original(r: &ObservedResponse, role: &str) -> Result<Vec<u8>, LabError> {
    let o = r.originals.get(role).ok_or_else(bad)?;
    let raw = bytes(&json!(o.body_base64), LIMIT, false)?;
    need(raw.len() as u64 == o.bytes && sagrada_lab::sha256(&raw) == o.sha256)?;
    Ok(raw)
}
fn interval(v: &Value, r: &ObservedResponse) -> Result<(), LabError> {
    let a = num(&v["started_monotonic_ns"], true)?;
    let b = num(&v["completed_monotonic_ns"], true)?;
    need(r.started_monotonic_ns <= a && a <= b && b <= r.completed_monotonic_ns)
}
fn source(v: &Value, raw: &[u8]) -> Result<(), LabError> {
    need(
        digest(&v["source_body_sha256"])? == sagrada_lab::sha256(raw)
            && num(&v["source_body_bytes"], true)? == raw.len() as u64,
    )
}
fn false_flags(v: &Value, names: &[&str]) -> Result<(), LabError> {
    need(names.iter().all(|n| v[*n] == false))
}
fn has_roles(f: &Finding, roles: &[&str]) -> bool {
    f.original_roles
        .iter()
        .map(String::as_str)
        .eq(roles.iter().copied())
}
fn combination(f: &Finding, status: FindingStatus, code: &str, roles: &[&str]) -> bool {
    f.status == status && f.code == code && has_roles(f, roles)
}
fn empty_finding(f: &Finding, prefix: &str) -> bool {
    combination(
        f,
        FindingStatus::Unavailable,
        &format!("{prefix}_observation_unavailable"),
        &[],
    ) || combination(
        f,
        FindingStatus::Mismatch,
        &format!("{prefix}_observation_refused"),
        &[],
    ) || combination(
        f,
        FindingStatus::Unavailable,
        &format!("{prefix}_original_exceeds_bound"),
        &[],
    )
}
fn truthy(v: &Value) -> bool {
    match v {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64() != Some(0.),
        Value::String(s) => !s.is_empty(),
        Value::Array(a) => !a.is_empty(),
        Value::Object(m) => !m.is_empty(),
    }
}
fn image_checks(raw: &[u8], expected_image: &str) -> Result<Value, LabError> {
    // Image bodies are JSON but may use the engine's original whitespace/order.
    let v = decode(raw, false)?;
    need(v.is_object() && v["Config"].is_object())?;
    let c = &v["Config"];
    let environment = match c["Env"].as_array() {
        Some(a) if a.iter().all(Value::is_string) => {
            let mut rows: Vec<&str> = a.iter().map(|x| x.as_str().unwrap()).collect();
            rows.sort_unstable();
            // Python image source uses UTF-8, not the lab ASCII-escaped codec.
            sagrada_lab::sha256(&serde_json::to_vec(&rows).map_err(|_| bad())?) == IMAGE_ENV
        }
        _ => false,
    };
    Ok(
        json!({"id_matches":v["Id"]==expected_image,"platform_matches":v["Os"]=="linux"&&v["Architecture"]=="amd64",
        "environment_matches":environment,"user_matches":c["User"]=="10001:10001",
        "entry_matches":c["Entrypoint"]==json!(["/usr/local/bin/python3.12","-I","-B","/opt/onesesh-tiny-stdio/worker.py"]),
        "workdir_matches":c["WorkingDir"]=="/opt/onesesh-tiny-stdio",
        "no_command_or_volumes":(c["Cmd"].is_null()||c["Cmd"]==json!([]))&&!truthy(&c["Volumes"])}),
    )
}
fn all_checks(v: &Value) -> Result<bool, LabError> {
    let m = v.as_object().ok_or_else(bad)?;
    need(m.values().all(Value::is_boolean))?;
    Ok(m.values().all(|v| v == true))
}
fn image_pair(raw: &[u8], p: &Value, r: &ObservedResponse, expected_image: &str) -> Result<(), LabError> {
    keys(
        p,
        &[
            "schema_version",
            "profile",
            "status",
            "image_id",
            "checks",
            "socket",
            "peer",
            "started_monotonic_ns",
            "completed_monotonic_ns",
            "source_body_sha256",
            "source_body_bytes",
            "dispatch_authority",
            "capacity_reserved",
            "service_identity_joined",
            "archived_source_joined",
        ],
    )?;
    need(
        p["schema_version"] == 1
            && p["profile"] == "fixed_tiny_image_inspection_v1"
            && p["image_id"] == expected_image,
    )?;
    let checks = image_checks(raw, expected_image)?;
    need(p["checks"] == checks)?;
    need(
        p["status"]
            == if all_checks(&checks)? {
                "matched"
            } else {
                "mismatch"
            },
    )?;
    let socket = &p["socket"];
    keys(
        socket,
        &["device", "inode", "mode", "uid", "gid", "ctime_ns"],
    )?;
    for (k, v) in socket.as_object().ok_or_else(bad)? {
        num(v, matches!(k.as_str(), "device" | "inode"))?;
    }
    let mode = num(&socket["mode"], false)?;
    need(socket["uid"] == 0 && mode & 0o170000 == 0o140000 && mode & 2 == 0)?;
    keys(&p["peer"], &["pid", "uid", "gid"])?;
    need(num(&p["peer"]["pid"], true)? <= i32::MAX as u64 && num(&p["peer"]["uid"], false)? == 0)?;
    num(&p["peer"]["gid"], false)?;
    false_flags(
        p,
        &[
            "dispatch_authority",
            "capacity_reserved",
            "service_identity_joined",
            "archived_source_joined",
        ],
    )?;
    source(p, raw)?;
    interval(p, r)
}

pub(super) fn validate(r: &ObservedResponse, e: &ClientEnrollment) -> Result<(), LabError> {
    let worker = r.findings.worker_service.as_ref().ok_or_else(bad)?;
    let mut seen = BTreeSet::new();
    for f in [
        &r.findings.physical_journal,
        &r.findings.service_package,
        &r.findings.coordinator_peer,
        &r.findings.image,
        &r.findings.canonical_storage,
        &r.findings.operating_window,
        worker,
    ] {
        for role in &f.original_roles {
            need(seen.insert(role) && r.originals.contains_key(role))?;
        }
    }
    need(seen == r.originals.keys().collect())?;
    if let Some(o) = r.originals.get("physical_journal") {
        let native = decode(&bytes(&json!(o.body_base64), LIMIT, false)?, true)?;
        need(
            native["collector_configuration_sha256"] == r.collector_configuration_sha256
                && native["status"]
                    == serde_json::to_value(&r.findings.physical_journal.status)
                        .map_err(|_| bad())?
                && native["code"] == r.findings.physical_journal.code
                && r.originals.contains_key("canonical_storage"),
        )?;
        need(
            if r.findings.physical_journal.status == FindingStatus::Matched {
                native["first"].is_object() && native["last"].is_object()
            } else {
                native["first"].is_null() && native["last"].is_null()
            },
        )?;
        let c = &native["canonical_storage"];
        keys(c, &["status", "code", "observation"])?;
        need(
            if r.findings.canonical_storage.status == FindingStatus::Matched {
                c["observation"].is_object()
                    && c["observation"]["schema_version"] == 1
                    && c["observation"]["profile"] == "held_canonical_storage_observation_v1"
                    && c["observation"]["physical_capacity_reserved"] == false
                    && c["observation"]["operationally_qualified"] == false
                    && c["observation"]["unqualified"]
                        == json!([
                            "finite_provider_workspace",
                            "authorized_operating_window",
                            "complete_competing_writer_scope",
                            "filesystem_reservation",
                            "sqlite_connection_settings"
                        ])
            } else {
                c["observation"].is_null()
            },
        )?;
    } else {
        need(!r.originals.contains_key("canonical_storage"))?;
    }
    let mut expected_image = IMAGE;
    if r.findings.service_package.status == FindingStatus::Matched {
        need(has_roles(
            &r.findings.service_package,
            &["worker_manifest", "worker_files"],
        ))?;
        let (manifest, _) = service::package(r, e)?;
        if manifest["profile"] == "fixed_policy_worker_service_release_v1" {
            expected_image = crate::tiny_release::POLICY_IMAGE;
        }
    }
    let f = &r.findings.image;
    if empty_finding(f, "image") {
        need(
            !r.originals.contains_key("image_original")
                && !r.originals.contains_key("image_inspection"),
        )?;
    } else {
        need(
            combination(
                f,
                FindingStatus::Matched,
                "image_configuration_matched",
                &ROLES[..2],
            ) || combination(
                f,
                FindingStatus::Mismatch,
                "image_configuration_mismatch",
                &ROLES[..2],
            ),
        )?;
        if expected_image == IMAGE {
            need(combination(
                &r.findings.operating_window,
                FindingStatus::Matched,
                "installed_window_inspected",
                &["operating_window_inspection"],
            ))?;
            let window_raw = original(r, "operating_window_inspection")?;
            crate::existing_host::operating_window_inspection::validate(
                &window_raw,
                &r.generation,
                &r.boot_id,
            )?;
            let window = decode(&window_raw, true)?;
            need(
                window["window_status"] == "current" && window["binding"]["worker_image_id"] == IMAGE,
            )?;
        } else {
            need(r.schema_version == 6 && !r.originals.contains_key("operating_window_inspection"))?;
        }
        let raw = original(r, "image_original")?;
        let p = decode(&original(r, "image_inspection")?, true)?;
        image_pair(&raw, &p, r, expected_image)?;
        need(p["status"] == serde_json::to_value(&f.status).map_err(|_| bad())?)?;
    }
    if empty_finding(worker, "worker_service") {
        need(
            !r.originals.contains_key("worker_service_original")
                && !r.originals.contains_key("worker_service_inspection"),
        )?;
    } else {
        need(has_roles(worker, &ROLES[2..]))?;
        let raw = original(r, "worker_service_original")?;
        let wrapper = decode(&original(r, "worker_service_inspection")?, true)?;
        keys(
            &wrapper,
            &[
                "schema_version",
                "profile",
                "component",
                "package_join",
                "dispatch_authority",
                "capacity_reserved",
                "operationally_qualified",
            ],
        )?;
        let derived = service::derive(&raw, &wrapper["component"], r, e)?;
        need(wrapper == derived)?;
        let states = [
            text(&wrapper["component"]["status"])?,
            text(&wrapper["package_join"]["status"])?,
        ];
        let (state, code) = if states.contains(&"mismatch") {
            (
                FindingStatus::Mismatch,
                "worker_service_configuration_mismatch",
            )
        } else if states == ["matched", "matched"] {
            (
                FindingStatus::Matched,
                "worker_service_configuration_matched",
            )
        } else {
            (
                FindingStatus::Unavailable,
                "worker_service_join_unavailable",
            )
        };
        need(combination(worker, state, code, &ROLES[2..]))?;
    }
    Ok(())
}

// Docker JSON is not a lab record: retain whitespace and permit finite numeric
// metadata, while rejecting duplicates at every level. serde_json's recursion
// and finite-number checks remain enabled; input already has the 32 KiB bound.
struct ImageJson(Value);
impl<'de> Deserialize<'de> for ImageJson {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ImageJson;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("finite unique-key Docker JSON")
            }
            fn visit_unit<E>(self) -> Result<ImageJson, E> {
                Ok(ImageJson(Value::Null))
            }
            fn visit_bool<E>(self, v: bool) -> Result<ImageJson, E> {
                Ok(ImageJson(Value::Bool(v)))
            }
            fn visit_i64<E>(self, v: i64) -> Result<ImageJson, E> {
                Ok(ImageJson(json!(v)))
            }
            fn visit_u64<E>(self, v: u64) -> Result<ImageJson, E> {
                Ok(ImageJson(json!(v)))
            }
            fn visit_f64<E: serde::de::Error>(self, v: f64) -> Result<ImageJson, E> {
                serde_json::Number::from_f64(v)
                    .map(|n| ImageJson(Value::Number(n)))
                    .ok_or_else(|| E::custom("nonfinite Docker number"))
            }
            fn visit_str<E>(self, v: &str) -> Result<ImageJson, E> {
                Ok(ImageJson(json!(v)))
            }
            fn visit_string<E>(self, v: String) -> Result<ImageJson, E> {
                Ok(ImageJson(Value::String(v)))
            }
            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<ImageJson, A::Error> {
                let mut rows = Vec::new();
                while let Some(v) = a.next_element::<ImageJson>()? {
                    rows.push(v.0);
                }
                Ok(ImageJson(Value::Array(rows)))
            }
            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut a: A,
            ) -> Result<ImageJson, A::Error> {
                let mut rows = serde_json::Map::new();
                while let Some(k) = a.next_key::<String>()? {
                    if rows.contains_key(&k) {
                        return Err(serde::de::Error::custom("duplicate Docker key"));
                    }
                    rows.insert(k, a.next_value::<ImageJson>()?.0);
                }
                Ok(ImageJson(Value::Object(rows)))
            }
        }
        d.deserialize_any(V)
    }
}
