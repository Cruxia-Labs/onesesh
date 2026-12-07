//! Bounded, nonsecret operator evidence. This does not authenticate a provider,
//! attest a mounted content digest, or settle a financial obligation.
#[path = "olmo_setup_mount_wire.rs"]
pub mod mount_wire;

use crate::{canonical_record_bytes, decode_record_json, invalid, validate_digest, LabError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const WORKSPACE_SHA: &str = "1cfc6fc14f3c9d3096b3fb9eae6bb3ed6781c4c4fdf7c7c5f98aa11f53c277b7";
pub const GUEST_SHA: &str = "f73f7a77591d4d111cfd75ab8afe776afbbf827795e7fc15200c1f828fa6ae3d";
pub const MANIFEST_SHA: &str = "1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf";
const ROOTS: [(&str, &str); 2] = [
    ("scratch", "/scratch/olmo"),
    ("publication", "/published/olmo"),
];
const ROLES: [&str; 3] = ["assets", "scratch", "publication"];
const BYTES: u64 = 5_946_844_695;
pub(super) const FILES: [(&str, u64); 7] = [
    ("config.json", 623),
    ("tokenizer.json", 7_137_177),
    ("tokenizer_config.json", 4_345),
    ("special_tokens_map.json", 125),
    ("model.safetensors.index.json", 14_873),
    ("model-00001-of-00002.safetensors", 4_983_360_992),
    ("model-00002-of-00002.safetensors", 956_326_560),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    CreateAssets,
    CreateScratch,
    CreatePublication,
    SeedAssets,
    Prepare,
    Verify,
}
impl Step {
    pub fn label(self) -> &'static str {
        match self {
            Self::CreateAssets => "create_assets",
            Self::CreateScratch => "create_scratch",
            Self::CreatePublication => "create_publication",
            Self::SeedAssets => "seed_assets",
            Self::Prepare => "prepare",
            Self::Verify => "verify",
        }
    }
    fn created(self) -> Option<&'static str> {
        match self {
            Self::CreateAssets => Some("assets"),
            Self::CreateScratch => Some("scratch"),
            Self::CreatePublication => Some("publication"),
            _ => None,
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Context {
    pub app_id: String,
    pub image_id: String,
    pub volume_ids: BTreeMap<String, String>,
}

fn check(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(invalid(
            "OLMo setup original differs from the fixed operation",
        ))
    }
}
fn sha(b: &[u8]) -> String {
    format!("{:x}", Sha256::digest(b))
}
fn hash(v: &Value) -> Result<String, LabError> {
    Ok(sha(&canonical_record_bytes(v)?))
}
fn name(role: &str) -> &'static str {
    match role {
        "assets" => "research-lab-olmo-assets-v1",
        "scratch" => "research-lab-olmo-scratch-v1",
        "publication" => "research-lab-olmo-publications-v1",
        _ => "",
    }
}
fn id(s: &str, prefix: &str) -> bool {
    s.strip_prefix(prefix).is_some_and(|s| {
        !s.is_empty()
            && s.len() <= 96
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    })
}
fn volume_id(s: &str) -> bool {
    id(s, "vo-") && s[3..].bytes().all(|b| b.is_ascii_alphanumeric())
}
fn keys(v: &Value, names: &[&str]) -> Result<(), LabError> {
    check(
        v.as_object()
            .is_some_and(|o| o.len() == names.len() && names.iter().all(|k| o.contains_key(*k))),
    )
}
fn string<'a>(v: &'a Value, key: &str) -> Result<&'a str, LabError> {
    v[key]
        .as_str()
        .ok_or_else(|| invalid("OLMo setup field missing"))
}
fn digest(v: &Value, key: &str) -> Result<(), LabError> {
    validate_digest(string(v, key)?)
}
fn var(mut n: u64, b: &mut Vec<u8>) {
    while n >= 128 {
        b.push((n as u8) | 128);
        n >>= 7;
    }
    b.push(n as u8);
}
fn number(out: &mut Vec<u8>, k: u64, v: u64) {
    var(k << 3, out);
    var(v, out);
}
fn float(out: &mut Vec<u8>, k: u64, v: f32) {
    var((k << 3) | 5, out);
    out.extend(v.to_le_bytes());
}
fn bytes(out: &mut Vec<u8>, k: u64, v: &[u8]) {
    var((k << 3) | 2, out);
    var(v.len() as u64, out);
    out.extend(v);
}
fn scalar(k: u64, s: &str) -> Vec<u8> {
    let mut b = Vec::new();
    bytes(&mut b, k, s.as_bytes());
    b
}
/// Canonical Modal Volume v2 wire encodings for a single read-only, one-block marker.
pub(super) fn marker_requests(volume: &str, name: &str, body: &[u8]) -> (String, String) {
    let path = format!("/{name}");
    let mut get = scalar(1, volume);
    bytes(&mut get, 2, path.as_bytes());
    let mut block = Vec::new();
    bytes(&mut block, 1, &Sha256::digest(body));
    let mut file = scalar(1, &path);
    number(&mut file, 2, body.len() as u64);
    bytes(&mut file, 3, &block);
    number(&mut file, 4, 0o444);
    let mut put = scalar(1, volume);
    bytes(&mut put, 2, &file);
    number(&mut put, 3, 1);
    (format!("{:x}", Sha256::digest(put)), format!("{:x}", Sha256::digest(get)))
}
fn volume_request(role: &str, creating: bool) -> Vec<u8> {
    let mut q = scalar(1, name(role));
    bytes(&mut q, 3, b"main");
    if creating {
        number(&mut q, 4, 2)
    }
    number(&mut q, 6, 2);
    q
}
fn list_request(id: &str) -> Vec<u8> {
    let mut q = scalar(1, id);
    bytes(&mut q, 2, b"/");
    q
}
fn cpu_name(step: Step, ctx: &Context) -> Result<String, LabError> {
    let h = hash(&json!([
        step.label(),
        ctx.app_id,
        ctx.image_id,
        crate::olmo::WORKER_IMAGE,
        ctx.volume_ids,
        GUEST_SHA
    ]))?;
    Ok(format!("olmo-vol-{}-{}", step.label(), &h[..32]))
}
fn cpu_request(step: Step, ctx: &Context, guest: &str) -> Result<Vec<u8>, LabError> {
    check(sha(guest.as_bytes()) == GUEST_SHA)?;
    let mut d = Vec::new();
    if step == Step::Verify {
        for arg in [
            "/usr/bin/setpriv",
            "--reuid=10001",
            "--regid=10001",
            "--clear-groups",
            "--no-new-privs",
        ] {
            bytes(&mut d, 1, arg.as_bytes())
        }
    }
    for arg in [
        "/opt/venv/bin/python",
        "-I",
        "-B",
        "-c",
        guest,
        step.label(),
    ] {
        bytes(&mut d, 1, arg.as_bytes())
    }
    bytes(&mut d, 3, ctx.image_id.as_bytes());
    let mut r = Vec::new();
    for (k, v) in [(2, 256), (3, 125), (5, 256), (7, 125)] {
        number(&mut r, k, v)
    }
    bytes(&mut d, 5, &r);
    number(&mut d, 7, 120);
    for (role, path) in ROOTS {
        let mut m = scalar(1, &ctx.volume_ids[role]);
        bytes(&mut m, 2, path.as_bytes());
        bytes(&mut d, 13, &m)
    }
    bytes(&mut d, 22, &[8, 2]);
    bytes(&mut d, 28, b"gvisor");
    bytes(&mut d, 30, cpu_name(step, ctx)?.as_bytes());
    let mut q = scalar(1, &ctx.app_id);
    bytes(&mut q, 2, &d);
    Ok(q)
}

pub fn selection(step: Step, ctx: &Context) -> Result<Value, LabError> {
    selection_for_profile(step, ctx, crate::operator_identity::FIXTURE_PROFILE)
}

pub fn selection_for_profile(step: Step, ctx: &Context, profile: &str) -> Result<Value, LabError> {
    check(
        crate::operator_identity::matches_historical_or_fixture_profile(profile)
            && id(&ctx.app_id, "ap-")
            && id(&ctx.image_id, "im-")
            && ctx
                .volume_ids
                .iter()
                .all(|(role, v)| ROLES.contains(&role.as_str()) && volume_id(v))
            && ctx.volume_ids.values().collect::<BTreeSet<_>>().len() == ctx.volume_ids.len(),
    )?;
    let operation = if let Some(role) = step.created() {
        check(!ctx.volume_ids.contains_key(role))?;
        json!({"method":"VolumeGetOrCreate","role":role,"name":name(role),"version":2,
               "creation":"create_fail_if_exists","request_sha256":sha(&volume_request(role,true))})
    } else {
        check(ctx.volume_ids.len() == 3)?;
        if step == Step::SeedAssets {
            json!({"method":"VolumePutFiles2","logical_batches":1,
            "force":false,"asset_manifest_sha256":MANIFEST_SHA,"files":7,"unique_source_bytes":BYTES,"mode":292})
        } else {
            json!({"method":"SandboxCreate","name":cpu_name(step,ctx)?,"guest_sha256":GUEST_SHA,
            "cpu_milli":125,"memory_mib":256,"timeout_seconds":120,"runtime":"gvisor","network":"blocked",
            "gpu_count":0,"mounts":{"scratch":"/scratch/olmo","publication":"/published/olmo"},"read_only":false,
            "worker_uid":if step==Step::Prepare{0}else{10001}})
        }
    };
    Ok(
        json!({"schema":"olmo-supervised-setup-selection/1","step":step,"context":ctx,"environment":"main",
        "workspace_name":profile,"workspace_id_sha256":WORKSPACE_SHA,"sdk_version":"1.4.2",
        "image_manifest_sha256":crate::olmo::WORKER_IMAGE,"operation":operation}),
    )
}
fn lookup(v: &Value, role: &str, volume: &str, create: bool) -> Result<(), LabError> {
    keys(
        v,
        &[
            "method",
            "request_sha256",
            "response_sha256",
            "volume_id",
            "version",
        ],
    )?;
    check(
        v["method"] == "VolumeGetOrCreate"
            && v["request_sha256"] == sha(&volume_request(role, create))
            && v["volume_id"] == volume
            && v["version"] == 2,
    )?;
    digest(v, "response_sha256")
}
fn hashes(v: &Value) -> Result<(), LabError> {
    let h = v
        .as_array()
        .ok_or_else(|| invalid("OLMo setup stream hashes required"))?;
    check(h.len() <= 128)?;
    for s in h {
        validate_digest(
            s.as_str()
                .ok_or_else(|| invalid("OLMo frame hash required"))?,
        )?
    }
    Ok(())
}
fn entries(full: bool, upload: bool) -> Vec<Value> {
    let mut rows = Vec::new();
    if full {
        for (path, size) in FILES {
            rows.push(if upload {
                json!({"path":format!("/{path}"),"size_bytes":size,"mode":292})
            } else {
                json!({"path":path,"size_bytes":size,"type":1})
            })
        }
    }
    rows.sort_by(|a, b| a["path"].as_str().cmp(&b["path"].as_str()));
    rows
}
fn listing(v: &Value, volume: &str, full: bool) -> Result<(), LabError> {
    keys(
        v,
        &[
            "method",
            "volume_id",
            "request_sha256",
            "response_sha256s",
            "stream_complete",
            "entries",
        ],
    )?;
    hashes(&v["response_sha256s"])?;
    check(
        v["method"] == "VolumeListFiles2"
            && v["volume_id"] == volume
            && v["request_sha256"] == sha(&list_request(volume))
            && v["stream_complete"] == true
            && v["entries"] == json!(entries(full, false))
            && (!full
                || v["response_sha256s"]
                    .as_array()
                    .is_some_and(|v| !v.is_empty())),
    )
}
fn seed_result(v: &Value, ctx: &Context) -> Result<(), LabError> {
    keys(v, &["lookups", "before", "after", "commit", "metadata"])?;
    for k in ["lookups", "before", "after"] {
        keys(&v[k], &ROLES)?;
    }
    for role in ROLES {
        let volume = &ctx.volume_ids[role];
        lookup(&v["lookups"][role], role, volume, false)?;
        listing(&v["before"][role], volume, false)?;
        listing(&v["after"][role], volume, role == "assets")?;
    }
    let c = &v["commit"];
    keys(
        c,
        &[
            "method",
            "volume_id",
            "disallow_overwrite_existing_files",
            "files",
            "missing_blocks",
            "request_sha256",
            "response_sha256",
            "put_files_rpc_count",
        ],
    )?;
    digest(c, "request_sha256")?;
    check(
        c["method"] == "VolumePutFiles2"
            && c["volume_id"] == ctx.volume_ids["assets"]
            && c["disallow_overwrite_existing_files"] == true
            && c["files"] == json!(entries(true, true))
            && c["missing_blocks"] == 0
            && c["response_sha256"] == sha(&[])
            && matches!(c["put_files_rpc_count"].as_u64(), Some(1 | 2))
            && v["metadata"]
                == json!({"schema":"olmo-volume-seed-metadata/1","volume_ids":ctx.volume_ids,"root_files":7,
            "unique_source_bytes":BYTES,"flat_root_metadata_matched":true,"mounted_sha256_verified":false}),
    )
}
fn cpu_result(step: Step, v: &Value, ctx: &Context) -> Result<(), LabError> {
    keys(
        v,
        &[
            "sandbox_id",
            "task_id",
            "guest_source",
            "create",
            "task",
            "wait",
            "stdout",
        ],
    )?;
    let sb = string(v, "sandbox_id")?;
    let ta = string(v, "task_id")?;
    check(id(sb, "sb-") && id(ta, "ta-"))?;
    let create = &v["create"];
    keys(create, &["method", "request_sha256", "response_sha256"])?;
    check(
        create["method"] == "SandboxCreate"
            && create["request_sha256"]
                == sha(&cpu_request(step, ctx, string(v, "guest_source")?)?)
            && create["response_sha256"] == sha(&scalar(1, sb)),
    )?;
    let task = &v["task"];
    keys(
        task,
        &[
            "method",
            "sandbox_id",
            "task_id",
            "request_sha256",
            "response_sha256",
        ],
    )?;
    check(
        task["method"] == "SandboxGetTaskId" && task["sandbox_id"] == sb && task["task_id"] == ta,
    )?;
    let mut task_request = scalar(1, sb);
    float(&mut task_request, 2, 30.0);
    number(&mut task_request, 3, 1);
    check(task["request_sha256"] == sha(&task_request))?;
    digest(task, "response_sha256")?;
    let wait = &v["wait"];
    keys(
        wait,
        &[
            "method",
            "sandbox_id",
            "status",
            "exitcode",
            "request_sha256",
            "response_sha256",
        ],
    )?;
    check(
        wait["method"] == "SandboxWait"
            && wait["sandbox_id"] == sb
            && wait["status"] == 1
            && wait["exitcode"] == 0,
    )?;
    let mut wait_request = scalar(1, sb);
    float(&mut wait_request, 2, 10.0);
    check(wait["request_sha256"] == sha(&wait_request))?;
    digest(wait, "response_sha256")?;
    let out = &v["stdout"];
    keys(
        out,
        &[
            "method",
            "sandbox_id",
            "task_id",
            "fd",
            "eof",
            "request_sha256",
            "frame_sha256s",
            "data",
        ],
    )?;
    check(
        out["method"] == "SandboxGetLogs"
            && out["sandbox_id"] == sb
            && out["task_id"] == ta
            && out["fd"] == 1
            && out["eof"] == true,
    )?;
    let mut stdout_request = scalar(1, sb);
    number(&mut stdout_request, 2, 1);
    float(&mut stdout_request, 3, 5.0);
    check(out["request_sha256"] == sha(&stdout_request))?;
    hashes(&out["frame_sha256s"])?;
    check(
        out["frame_sha256s"]
            .as_array()
            .is_some_and(|h| !h.is_empty()),
    )?;
    let text = string(out, "data")?;
    check(text.len() <= 2048 && text.ends_with('\n') && text.lines().count() == 1)?;
    let result = decode_record_json(text.as_bytes())?;
    keys(
        &result,
        &[
            "schema",
            "action",
            "before",
            "after",
            "mounted_directories_empty",
            "worker_workspace_checks",
        ],
    )?;
    let target = json!([10001, 10001, 448]);
    let paths = ["/scratch/olmo", "/published/olmo"];
    keys(&result["before"], &paths)?;
    keys(&result["after"], &paths)?;
    for p in paths {
        let before = result["before"][p]
            .as_array()
            .ok_or_else(|| invalid("OLMo root attributes missing"))?;
        check(
            before.len() == 3
                && before[..2]
                    .iter()
                    .all(|x| x.as_u64().is_some_and(|n| n <= u32::MAX as u64))
                && before[2].as_u64().is_some_and(|n| n <= 0o7777)
                && result["after"][p] == target
                && (step != Step::Verify || result["before"][p] == target),
        )?;
    }
    check(
        result["schema"] == "olmo-empty-writer-volume-roots/1"
            && result["action"] == step.label()
            && result["mounted_directories_empty"] == true
            && result["worker_workspace_checks"] == (step == Step::Verify),
    )
}

pub fn verify_result(
    step: Step,
    ctx: &Context,
    original: &Value,
) -> Result<Option<String>, LabError> {
    keys(
        original,
        &[
            "schema",
            "selection_sha256",
            "workspace_id_sha256",
            "workspace_name",
            "evidence",
        ],
    )?;
    let ws = string(original, "workspace_name")?;
    let selected = selection_for_profile(step, ctx, ws)?;

    check(
        original["schema"] == "olmo-supervised-setup-result/1"
            && original["selection_sha256"] == hash(&selected)?
            && original["workspace_id_sha256"] == WORKSPACE_SHA
            && crate::operator_identity::matches_historical_or_fixture_profile(ws),
    )?;
    let v = &original["evidence"];
    if let Some(role) = step.created() {
        keys(v, &["volume_id", "create", "lookup"])?;
        let volume = string(v, "volume_id")?;
        check(volume_id(volume) && !ctx.volume_ids.values().any(|old| old == volume))?;
        lookup(&v["create"], role, volume, true)?;
        lookup(&v["lookup"], role, volume, false)?;
        return Ok(Some(volume.into()));
    }
    if step == Step::SeedAssets {
        seed_result(v, ctx)?
    } else {
        cpu_result(step, v, ctx)?
    };
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        Context {
            app_id: "ap-fixture".into(),
            image_id: "im-fixture".into(),
            volume_ids: BTreeMap::new(),
        }
    }
    #[test]
    fn fresh_creation_requires_distinct_lookup_and_known_workspace() {
        let ctx = context();
        let selected = selection(Step::CreateAssets, &ctx).unwrap();
        let q = |create| {
            json!({"method":"VolumeGetOrCreate","request_sha256":sha(&volume_request("assets",create)),
            "response_sha256":"a".repeat(64),"volume_id":"vo-fixture","version":2})
        };
        assert_eq!(
            q(false)["request_sha256"],
            "dfcb87fb18ee2ccb900ee6b9d166aae1712667dee1f90744cee55e99c48dcc72"
        );
        let r = json!({"schema":"olmo-supervised-setup-result/1","selection_sha256":hash(&selected).unwrap(),
            "workspace_id_sha256":WORKSPACE_SHA,"workspace_name":crate::operator_identity::FIXTURE_PROFILE,"evidence":{
                "volume_id":"vo-fixture","create":q(true),"lookup":q(false)}});
        assert_eq!(
            verify_result(Step::CreateAssets, &ctx, &r)
                .unwrap()
                .as_deref(),
            Some("vo-fixture")
        );
        for (path, bad) in [
            ("/workspace_id_sha256", json!("0".repeat(64))),
            ("/evidence/lookup", q(true)),
            ("/evidence/create/version", json!(1)),
            ("/evidence/lookup/volume_id", json!("vo-other")),
        ] {
            let mut other = r.clone();
            *other.pointer_mut(path).unwrap() = bad;
            assert!(verify_result(Step::CreateAssets, &ctx, &other).is_err());
        }
        let mut ctx = ctx;
        ctx.volume_ids.insert("assets".into(), "vo-fixture".into());
        assert!(selection(Step::CreateAssets, &ctx).is_err());
        assert!(selection(Step::Prepare, &ctx).is_err());
    }
    #[test]
    fn generated_sdk_receipt_corpus() {
        let Ok(p) = std::env::var("OLMO_SETUP_GENERATED_CORPUS") else {
            return;
        };
        let cases: Vec<Value> = serde_json::from_slice(&std::fs::read(p).unwrap()).unwrap();
        assert_eq!(cases.len(), 6);
        for sample in cases {
            let step: Step = serde_json::from_value(sample["step"].clone()).unwrap();
            let ctx: Context = serde_json::from_value(sample["context"].clone()).unwrap();
            assert_eq!(selection(step, &ctx).unwrap(), sample["selection"]);
            assert!(
                verify_result(step, &ctx, &sample["result"]).is_ok(),
                "{:?}",
                step
            );
            let mut bad = sample["result"].clone();
            match step {
                Step::SeedAssets => {
                    bad["evidence"]["after"]["assets"]["entries"]
                        .as_array_mut()
                        .unwrap()
                        .pop();
                }
                Step::Prepare | Step::Verify => {
                    bad["evidence"]["stdout"]["task_id"] = json!("ta-other")
                }
                _ => bad["evidence"]["lookup"]["volume_id"] = json!("vo-other"),
            }
            assert!(verify_result(step, &ctx, &bad).is_err());
        }
    }
}
