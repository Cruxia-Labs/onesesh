//! Numerical role selection from the captured execution's original grants.
//! This check has no information about native sandbox collection or payment.
use lab_artifacts::ArtifactStore;
use lab_core::{
    execution::{Inputs, ResourceClass},
    olmo::{Role, PLAN, WORKER_IMAGE, WRITER},
    LabError,
};
use serde_json::{value::RawValue, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};

const MANIFEST: &str = "1559c3c0498f45bf416c77b2cfdbff2f6a543ad5865a5e421355aff0d9fa06cf";
pub(crate) const CACHE: &str = "11c684f3a9f6b38ff2c01aae97451ed197512ae4e883d04ecb25e267321d44be";
const CONSTRUCTION: &str = "b3047c67ff68af438af5c19a4d125957b362070fb5159764142dc97f5513bed8";
const DATA: &str = "525eb30f5fce0f0497e4e982d734588a50dc0785c5391a0c25b1e494cb2e1d3f";
// From the released language_reader_supervisor and numerical reader source maps.
const READER_SOURCES: &str = "feb3a3c59b291d77a0c38bfeacdea5658064682ebabb4bb8653df2dc1213f06d";
const SUPERVISOR_SOURCES: &str = "3ea9648e04e090d4944f8ebd166497381abc3892cde402cbd1df42ef610cc79c";
const MAX: usize = 2 * 1024 * 1024;
fn refused() -> LabError {
    LabError::Invalid("Original OLMo numerical role differs".into())
}
fn need(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(refused())
    }
}
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str().ok_or_else(refused)
}
fn fields(v: &Value, allowed: &[&str]) -> Result<(), LabError> {
    let obj = v.as_object().ok_or_else(refused)?;
    need(obj.len() == allowed.len() && allowed.iter().all(|k| obj.contains_key(*k)))
}
fn hash_bytes(raw: &[u8]) -> String {
    sagrada_lab::sha256(raw)
}
fn hash_plain(v: &Value) -> Result<String, LabError> {
    Ok(hash_bytes(&lab_core::canonical_artifact_record_bytes_v1(
        v,
    )?))
}
fn hash_field(raw: &[u8], field: &str) -> Result<String, LabError> {
    let map: BTreeMap<String, &RawValue> = serde_json::from_slice(raw).map_err(|_| refused())?;
    Ok(hash_bytes(
        map.get(field).ok_or_else(refused)?.get().as_bytes(),
    ))
}
// Python's scientific results contain real-valued fields. Retain their exact
// original lexical bytes and reject duplicate keys at every depth. A Rust
// float re-serialization can change the exponent spelling and thus the hash.
fn strict(raw: &[u8], depth: usize) -> Result<(), LabError> {
    need(depth <= 64 && !raw.is_empty() && raw.len() <= MAX)?;
    match raw[0] {
        b'{' => {
            let map: BTreeMap<String, &RawValue> =
                serde_json::from_slice(raw).map_err(|_| refused())?;
            need(serde_json::to_vec(&map).map_err(|_| refused())? == raw)?;
            for child in map.values() {
                strict(child.get().as_bytes(), depth + 1)?;
            }
        }
        b'[' => {
            let rows: Vec<&RawValue> = serde_json::from_slice(raw).map_err(|_| refused())?;
            need(serde_json::to_vec(&rows).map_err(|_| refused())? == raw)?;
            for child in rows {
                strict(child.get().as_bytes(), depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}
pub(super) fn parse(raw: &[u8]) -> Result<Value, LabError> {
    strict(raw, 0)?;
    serde_json::from_slice(raw).map_err(|_| refused())
}
fn clean_root(s: &str) -> Result<&Path, LabError> {
    need(
        s.starts_with('/')
            && s.len() > 1
            && !s.contains('\\')
            && !s.contains('\0')
            && s[1..].split('/').all(|v| !matches!(v, "" | "." | "..")),
    )?;
    Ok(Path::new(s))
}
fn independent_paths(a: &Path, b: &Path) -> bool {
    !a.starts_with(b) && !b.starts_with(a)
}
pub(super) fn writer(enroll: &Value) -> Result<Role, LabError> {
    fields(
        enroll,
        &[
            "schema",
            "arm",
            "route",
            "construction_sha256",
            "asset_manifest_sha256",
            "workload_sha256",
            "asset_root",
            "scratch_root",
            "publication_root",
            "volume",
            "max_checkpoint_bytes",
        ],
    )?;
    need(
        enroll["schema"] == "language-writer-enrollment/1"
            && enroll["route"] == "pinned_pretrained"
            && enroll["arm"] == "native"
            && enroll["construction_sha256"] == CONSTRUCTION
            && enroll["asset_manifest_sha256"] == MANIFEST
            && enroll["workload_sha256"] == DATA
            && enroll["max_checkpoint_bytes"]
                .as_u64()
                .is_some_and(|n| n > 2 * 17_939_874_840 && n <= 1 << 40),
    )?;
    lab_core::validate_id(text(enroll, "volume")?)?;
    let a = clean_root(text(enroll, "asset_root")?)?;
    let b = clean_root(text(enroll, "scratch_root")?)?;
    let c = clean_root(text(enroll, "publication_root")?)?;
    need(independent_paths(a, b) && independent_paths(b, c) && independent_paths(a, c))?;
    Ok(Role::Writer)
}

fn normalized_reference(source: &Value) -> Result<Value, LabError> {
    let mut out = source.clone();
    let objects = out
        .get_mut("objects")
        .and_then(Value::as_array_mut)
        .ok_or_else(refused)?;
    need(objects.len() == 2 && objects[0]["sha256"] != objects[1]["sha256"])?;
    objects.sort_by(|a, b| a["role"].as_str().cmp(&b["role"].as_str()));
    Ok(out)
}

pub(super) fn reader(req: &Value, original: &[u8], release: &Value) -> Result<Role, LabError> {
    reader_at(req,original,release,None)
}
pub(super) fn reader_at(req: &Value, original: &[u8], release: &Value, protected_root:Option<&str>) -> Result<Role, LabError> {
    fields(
        req,
        &[
            "schema",
            "route",
            "asset_root",
            "bindings",
            "construction",
            "expected_context",
            "lifecycle_config",
            "materialized_root",
            "max_total_bytes",
            "publication_root",
            "reference",
            "source_sha256",
            "tensor_sha256",
        ],
    )?;
    let report = parse(original)?;
    let life = &report["lifecycle"];
    let handoff = &report["checkpoint_handoff"];
    let ctx = &req["expected_context"];
    let ctor = &req["construction"];
    let loaded = &report["construction"];
    let cfg = &req["lifecycle_config"];
    let rf = &req["reference"];
    let image=format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker@sha256:{WORKER_IMAGE}");
    let release_sources = release["source_sha256"].as_object().ok_or_else(refused)?;
    let reader_sources = req["source_sha256"].as_object().ok_or_else(refused)?;
    let mut actual = serde_json::Map::new();
    for (name, pin) in reader_sources {
        need(release_sources.get(name) == Some(pin))?;
        actual.insert(name.clone(), pin.clone());
    }
    actual.insert(
        "language_reader_supervisor.py".into(),
        release_sources
            .get("language_reader_supervisor.py")
            .ok_or_else(refused)?
            .clone(),
    );
    need(
        req["route"] == "pinned_pretrained"
            && release["schema"] == "language-remote-release/1"
            && release["route"] == "pinned_pretrained"
            && release["resource"] == "gpu"
            && release["backend"] == "olmo_lifecycle_v1"
            && release["image"] == image
            && release["runtime_sha256"] == ctx["runtime_sha256"]
            && release["operations"]
                .as_array()
                .is_some_and(|ops| ops.iter().any(|op| op == "read_checkpoint"))
            && hash_plain(&req["source_sha256"])? == READER_SOURCES
            && hash_plain(&Value::Object(actual))? == SUPERVISOR_SOURCES
            && hash_plain(ctor)? == CONSTRUCTION
            && loaded["manifest_sha256"] == MANIFEST
            && loaded["schema"] == "olmo-offline-construction/1"
            && loaded["model"] == "allenai/OLMo-2-0425-1B"
            && loaded["revision"] == "a1847dff35000b4271fa70afc5db10fd29fedbdf"
            && loaded["device"] == ctor["device"]
            && loaded["bf16"] == true
            && loaded["master_dtype"] == "torch.float32"
            && loaded["torch_version"] == ctor["expected_torch_version"]
            && loaded["seed"] == ctor["seed"]
            && loaded["generated_fixture_only"] == false
            && loaded["pinned_pretrained_bytes_loaded"] == true
            && report["schema"] == "language-worker-local-result/1"
            && handoff["lifecycle_result_sha256"] == hash_field(original, "lifecycle")?
            && life["status"] == "completed-local-engineering"
            && life["arm"] == "native"
            && life["initial_trainer_step"] == 0
            && life["updates_completed_here"] == 3
            && life["final_trainer_step"] == 3
            && life["update_receipts"].as_array().is_some_and(|items| {
                items.len() == 3
                    && items.iter().enumerate().all(|(index,v)| {
                        v["optimizer_steps"] == index+1
                            && v["global_loss_mean"].as_f64().is_some_and(f64::is_finite)
                    })
            })
            && handoff["context"] == *ctx
            && life["config"] == *cfg
            && life["bindings"] == req["bindings"]
            && cfg["workload_sha256"] == DATA
            && ctx["data_sha256"] == DATA
            && ctx["parent_sha256"] == req["bindings"]["initial_model_sha256"],
    )?;
    fields(
        ctx,
        &[
            "attempt_id",
            "execution_id",
            "volume",
            "parent_sha256",
            "plan_sha256",
            "data_sha256",
            "runtime_sha256",
        ],
    )?;
    for k in ["attempt_id", "execution_id", "volume"] {
        lab_core::validate_id(text(ctx, k)?)?;
    }
    for k in [
        "parent_sha256",
        "plan_sha256",
        "data_sha256",
        "runtime_sha256",
    ] {
        lab_core::validate_digest(text(ctx, k)?)?;
    }
    let (label, role) = match rf["completed_updates"].as_u64() {
        Some(2) => ("boundary2", Role::ReadUpdate2),
        Some(3) => ("final3", Role::ReadUpdate3),
        _ => return Err(refused()),
    };
    let published = &handoff["published"][label];
    let ck = &life["checkpoints"][label];
    fields(
        rf,
        &[
            "schema",
            "backend",
            "completed_updates",
            "objects",
            "attempt_id",
            "execution_id",
            "volume",
            "parent_sha256",
            "plan_sha256",
            "data_sha256",
            "runtime_sha256",
        ],
    )?;
    need(
        rf["backend"] == "modal-volume"
            && rf["schema"] == "backend-checkpoint-joint/1"
            && *rf == normalized_reference(&published["reference"])?
            && ctx
                .as_object()
                .ok_or_else(refused)?
                .iter()
                .all(|(k, v)| &rf[k] == v)
            && ck["origin"] == "this-run"
            && ck["step"] == rf["completed_updates"]
            && ck["tensor_sha256"] == req["tensor_sha256"],
    )?;
    lab_core::validate_digest(text(req, "tensor_sha256")?)?;
    let mut identity = rf.as_object().ok_or_else(refused)?.clone();
    identity.remove("backend");
    let format = identity.remove("schema").ok_or_else(refused)?;
    identity.insert("checkpoint_format".into(), format);
    let objects = identity
        .get_mut("objects")
        .and_then(Value::as_array_mut)
        .ok_or_else(refused)?;
    need(objects.len() == 2)?;
    objects.sort_by(|a, b| a["role"].as_str().cmp(&b["role"].as_str()));
    let bound = req["max_total_bytes"]
        .as_u64()
        .filter(|n| *n > 0 && *n <= 1 << 40)
        .ok_or_else(refused)?;
    let mut total = 0u64;
    for (obj, name) in objects.iter().zip(["manifest", "payload"]) {
        fields(obj, &["role", "size_bytes", "sha256"])?;
        lab_core::validate_digest(text(obj, "sha256")?)?;
        let n = obj["size_bytes"]
            .as_u64()
            .filter(|n| *n > 0 && *n <= bound)
            .ok_or_else(refused)?;
        total += n;
        need(
            obj["role"] == name
                && obj["sha256"] == ck[format!("{name}_sha256")]
                && (name != "payload" || obj["size_bytes"] == ck["payload_bytes"]),
        )?;
    }
    let reference_id = format!(
        "backend_checkpoint_{}",
        hash_plain(&Value::Object(identity))?
    );
    let published_path = clean_root(text(req, "publication_root")?)?;
    let materialized = clean_root(text(req, "materialized_root")?)?;
    let assets = clean_root(text(req, "asset_root")?)?;
    need(
        total <= bound
            && published["reference_id"] == reference_id
            && match protected_root {
                Some(root) => published_path==Path::new(root).join(&reference_id),
                None=>published_path.ends_with(
                Path::new(text(ctx, "execution_id")?)
                    .join(text(ctx, "attempt_id")?)
                    .join(&reference_id),
            ),
            }
            && !materialized.ends_with(
                Path::new(text(ctx, "execution_id")?)
                    .join(text(ctx, "attempt_id")?)
                    .join("materialized"),
            )
            && materialized.ends_with("materialized")
            && independent_paths(published_path, materialized)
            && independent_paths(assets, materialized),
    )?;
    Ok(role)
}

/// `inputs` must come from the current Store capture with active grants.
/// The paid sender independently requires provider custody of the writer report.
pub(crate) fn find_numerical_role(
    inputs: &Inputs,
    artifacts: &ArtifactStore,
    request: &[u8],
) -> Result<Option<Role>, LabError> {
    let Inputs::Objects {
        specification_sha256,
        instrument_sha256,
        request_sha256,
        grant_bindings,
        resource_class,
        ..
    } = inputs
    else {
        return Ok(None);
    };
    if request.len() > 1024 * 1024 {
        return Ok(None);
    }
    let Ok(req) = serde_json::from_slice::<Value>(request) else {
        return Ok(None);
    };
    let schema = req["schema"].as_str();
    if !matches!(
        schema,
        Some("language-writer-command/1" | "language-checkpoint-reader/1")
    ) {
        return Ok(None);
    }
    strict(request, 0)?;
    need(
        req["route"] == "pinned_pretrained"
            && *resource_class == ResourceClass::Gpu
            && hash_bytes(request) == *request_sha256,
    )?;
    let mut grants = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for b in grant_bindings {
        need(
            b.version > 0 && ids.insert(&b.grant_id) && grants.insert(b.artifact_sha256.as_str()),
        )?;
    }
    let req_pin = request_sha256.as_str();
    let instrument = instrument_sha256.as_str();
    need(grants.contains(req_pin) && grants.contains(instrument) && req_pin != instrument)?;
    let open = |pin: &str| -> Result<Vec<u8>, LabError> {
        let raw = artifacts.read(pin).map_err(crate::storage)?;
        need(!raw.is_empty() && raw.len() <= MAX && hash_bytes(&raw) == pin)?;
        Ok(raw)
    };
    need(open(req_pin)? == request)?;
    let release = parse(&open(instrument)?)?;
    if schema == Some("language-writer-command/1") {
        need(
            req_pin == WRITER
                && specification_sha256 == PLAN
                && grants == BTreeSet::from([PLAN, WRITER, CACHE, MANIFEST, instrument]),
        )?;
        for pin in [PLAN, CACHE, MANIFEST] {
            open(pin)?;
        }
        return writer(&release).map(Some);
    }
    need(specification_sha256 == PLAN || specification_sha256 == req_pin)?;
    let mut remaining = grants;
    remaining.remove(req_pin);
    remaining.remove(instrument);
    if specification_sha256 == PLAN {
        need(remaining.contains(PLAN))?;
    }
    if remaining.remove(PLAN) {
        open(PLAN)?;
    }
    need(remaining.len() == 1)?;
    let original = open(remaining.first().ok_or_else(refused)?)?;
    // Hash scientific subdocuments as Python serialized them, including floats.
    let request_raw: BTreeMap<String, &RawValue> =
        serde_json::from_slice(request).map_err(|_| refused())?;
    let config = request_raw
        .get("lifecycle_config")
        .ok_or_else(refused)?
        .get()
        .as_bytes();
    need(
        req["expected_context"]["plan_sha256"] == hash_bytes(config)
            && req["expected_context"]["runtime_sha256"] == hash_field(config, "runtime")?,
    )?;
    let candidate_root = std::path::Path::new(text(&req,"publication_root")?).parent()
        .filter(|p| *p==std::path::Path::new("/olmo-checkpoint-read-v1")).and_then(|p|p.to_str());
    reader_at(&req, &original, &release, candidate_root).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lab_core::science::GrantBinding;
    use serde_json::json;

    #[test]
    fn numerical_float_spelling_is_original_and_duplicate_keys_are_refused() {
        let raw = br#"{"config":{"learning_rate":1e-05,"step":3}}"#;
        assert!(parse(raw).is_ok());
        assert_eq!(
            hash_field(raw, "config").unwrap(),
            hash_bytes(br#"{"learning_rate":1e-05,"step":3}"#)
        );
        for malformed in [
            br#"{"a":{"x":1,"x":2}}"#.as_slice(),
            br#"{"b":1,"a":2}"#,
            br#"{"a":[{"x":0,"x":1}]}"#,
        ] {
            assert!(parse(malformed).is_err());
        }
    }

    #[test]
    fn writer_enrollment_selects_only_pinned_native_and_separate_roots() {
        let good = json!({"schema":"language-writer-enrollment/1","route":"pinned_pretrained","arm":"native",
            "construction_sha256":CONSTRUCTION,"asset_manifest_sha256":MANIFEST,"workload_sha256":DATA,
            "asset_root":"/assets","scratch_root":"/scratch","publication_root":"/publish","volume":"vo-one","max_checkpoint_bytes":40000000000u64});
        assert_eq!(writer(&good).unwrap(), Role::Writer);
        for (key, value) in [
            ("route", json!("generated_cpu_fixture")),
            ("publication_root", json!("/scratch/other")),
            ("max_checkpoint_bytes", json!(42)),
            ("asset_manifest_sha256", json!(WRITER)),
        ] {
            let mut bad = good.clone();
            bad[key] = value;
            assert!(writer(&bad).is_err());
        }
    }

    #[test]
    fn unrelated_inputs_and_ungranted_readers_cannot_select_work() {
        let temp = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::create(&temp.path().join("objects")).unwrap();
        assert_eq!(
            find_numerical_role(&Inputs::StateOnly, &artifacts, b"{}").unwrap(),
            None
        );
        let inputs = Inputs::Objects {
            specification_sha256: PLAN.into(),
            instrument_sha256: MANIFEST.into(),
            request_sha256: CACHE.into(),
            grant_bindings: vec![],
            resource_class: ResourceClass::Gpu,
            source_model: None,
        };
        assert_eq!(
            find_numerical_role(&inputs, &artifacts, b"{}").unwrap(),
            None
        );
        assert!(find_numerical_role(
            &inputs,
            &artifacts,
            br#"{"route":"pinned_pretrained","schema":"language-checkpoint-reader/1"}"#
        )
        .is_err());
    }

    /// Local qualification fixture prepared by the numerical director using
    /// the immutable real plan and granted synthetic provider reports.
    #[test]
    #[ignore = "requires the public numerical director fixture directory"]
    fn director_originals_match_both_separately_admitted_readers() {
        let source =
            std::path::PathBuf::from(std::env::var_os("OLMO_ROLE_QUALIFICATION_ROOT").unwrap());
        let temp = tempfile::tempdir().unwrap();
        let artifacts = ArtifactStore::create(&temp.path().join("objects")).unwrap();
        let put = |name: &str| {
            let b = std::fs::read(source.join(name)).unwrap();
            let pin = artifacts.put(&b).unwrap().sha256;
            (b, pin)
        };
        let (_, plan) = put("plan");
        let (command, command_pin) = put("command");
        let (_, enrollment) = put("instrument");
        let (_, manifest) = put("manifest");
        let (_, cache) = put("cache");
        let grant_bindings = [&plan, &command_pin, &enrollment, &manifest, &cache]
            .into_iter()
            .enumerate()
            .map(|(i, pin)| GrantBinding {
                grant_id: format!("writer-{i}"),
                version: 1,
                artifact_sha256: pin.clone(),
            })
            .collect();
        let writer_inputs = Inputs::Objects {
            specification_sha256: plan.clone(),
            instrument_sha256: enrollment,
            request_sha256: command_pin,
            grant_bindings,
            resource_class: ResourceClass::Gpu,
            source_model: None,
        };
        assert_eq!(
            find_numerical_role(&writer_inputs, &artifacts, &command).unwrap(),
            Some(Role::Writer)
        );
        let (_, instrument) = put("release");
        let (_, producer) = put("writer-result");
        for (label, role) in [
            ("boundary2", Role::ReadUpdate2),
            ("final3", Role::ReadUpdate3),
        ] {
            let (request, pin) = put(label);
            let grants = [&plan, &instrument, &producer, &pin]
                .into_iter()
                .enumerate()
                .map(|(n, p)| GrantBinding {
                    grant_id: format!("original-{n}"),
                    version: 1,
                    artifact_sha256: p.clone(),
                })
                .collect();
            let inputs = Inputs::Objects {
                specification_sha256: plan.clone(),
                request_sha256: pin,
                instrument_sha256: instrument.clone(),
                grant_bindings: grants,
                resource_class: ResourceClass::Gpu,
                source_model: None,
            };
            assert_eq!(
                find_numerical_role(&inputs, &artifacts, &request).unwrap(),
                Some(role)
            );
            let mut bad = inputs.clone();
            if let Inputs::Objects { grant_bindings, .. } = &mut bad {
                grant_bindings.retain(|g| g.artifact_sha256 != producer);
            }
            assert!(find_numerical_role(&bad, &artifacts, &request).is_err());
        }
    }
}

#[path = "olmo_numerical_output.rs"]
mod numerical_output;
pub(crate) use numerical_output::verify_hosted_output;
