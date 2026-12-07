//! Per-process numerical result inside the separately authenticated native stdout.
use super::*;

const GPU: &str = "single-process single-device CUDA BF16 with FP32 masters; no DDP";

fn raw_field<'a>(raw: &'a [u8], key: &str) -> Result<&'a [u8], LabError> {
    let map: BTreeMap<String, &'a RawValue> = serde_json::from_slice(raw).map_err(|_| refused())?;
    Ok(map.get(key).ok_or_else(refused)?.get().as_bytes())
}
fn construction(req: &Value, output: &Value) -> Result<(), LabError> {
    let ctor = &req["construction"];
    let built = &output["construction"];
    need(
        hash_plain(ctor)? == CONSTRUCTION
            && built["schema"] == "olmo-offline-construction/1"
            && built["manifest_sha256"] == MANIFEST
            && built["model"] == "allenai/OLMo-2-0425-1B"
            && built["revision"] == "a1847dff35000b4271fa70afc5db10fd29fedbdf"
            && built["device"] == ctor["device"]
            && built["bf16"] == true
            && built["torch_version"] == ctor["expected_torch_version"]
            && built["seed"] == ctor["seed"]
            && built["master_dtype"] == "torch.float32"
            && built["generated_fixture_only"] == false
            && built["pinned_pretrained_bytes_loaded"] == true,
    )
}
fn reference(r: &Value, ctx: &Value, step: u64) -> Result<(String, Value, u64), LabError> {
    let r = normalized_reference(r)?;
    fields(
        &r,
        &[
            "backend",
            "schema",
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
        r["backend"] == "modal-volume"
            && r["schema"] == "backend-checkpoint-joint/1"
            && r["completed_updates"] == step
            && ctx
                .as_object()
                .ok_or_else(refused)?
                .iter()
                .all(|(k, v)| r[k] == *v),
    )?;
    let objects = &r["objects"];
    let mut total = 0u64;
    for (obj, name) in objects
        .as_array()
        .ok_or_else(refused)?
        .iter()
        .zip(["manifest", "payload"])
    {
        fields(obj, &["sha256", "size_bytes", "role"])?;
        lab_core::validate_digest(text(obj, "sha256")?)?;
        need(obj["role"] == name)?;
        total = total
            .checked_add(
                obj["size_bytes"]
                    .as_u64()
                    .filter(|x| *x > 0 && *x <= 1 << 40)
                    .ok_or_else(refused)?,
            )
            .ok_or_else(refused)?;
    }
    let mut id = r.as_object().ok_or_else(refused)?.clone();
    id.remove("backend");
    let schema = id.remove("schema").ok_or_else(refused)?;
    id.insert("checkpoint_format".into(), schema);
    Ok((
        format!("backend_checkpoint_{}", hash_plain(&Value::Object(id))?),
        objects.clone(),
        total,
    ))
}
fn cursor(v: &Value, step: u64) -> bool {
    *v == serde_json::json!({"global_update":step,"global_batches_completed":step,"within_episode":0})
}
fn diagnostics(req: &Value, life: &Value) -> Result<(), LabError> {
    let episodes = req["episodes"].as_array().ok_or_else(refused)?;
    let mut expected = Vec::new();
    let ids = life["config"]["episode_ids"]
        .as_array()
        .ok_or_else(refused)?;
    need(episodes.len() == 2 && ids.len() == 2 && ids[0] != ids[1])?;
    for (ep, id) in episodes.iter().zip(ids) {
        let episode_id = format!("episode:{}", hash_plain(ep)?);
        need(*id == episode_id)?;
        let questions = ep["questions"].as_array().ok_or_else(refused)?;
        need(questions.len() == 4)?;
        for question in questions {
            expected.push((id, &question["request_id"], &question["after_event"]));
        }
    }
    let actual = life["diagnostics"]["outputs"]
        .as_array()
        .ok_or_else(refused)?;
    need(
        actual.len() == expected.len()
            && actual.iter().zip(expected).all(|(o, (id, q, step))| {
                o["episode_id"] == *id
                    && o["request_id"] == *q
                    && o["cutoff"] == *step
                    && o["output_complete_for_reported_stop"] == true
                    && o["generated"]["token_ids"].is_array()
            }),
    )
}
fn writer_check(req: &Value, out: &Value, raw: &[u8], ctx: &Value) -> Result<(), LabError> {
    let life = &out["lifecycle"];
    let h = &out["checkpoint_handoff"];
    construction(req, out)?;
    let exact_life = raw_field(raw, "lifecycle")?;
    let exact_config = raw_field(exact_life, "config")?;
    need(
        out["schema"] == "language-worker-local-result/1"
            && life["format"] == "olmo-local-lifecycle/1"
            && life["arm"] == "native"
            && life["execution_mode"] == GPU
            && life["status"] == "completed-local-engineering"
            && life["initial_trainer_step"] == 0
            && life["updates_completed_here"] == 3
            && life["final_trainer_step"] == 3
            && life["config"]["global_episode_batch"] == 2
            && life["config"]["workload_sha256"] == DATA
            && life["bindings"]["initial_model_sha256"] == ctx["parent_sha256"]
            && h["schema"] == "language-checkpoint-handoff/1"
            && h["inherited"] == serde_json::json!([])
            && h["lifecycle_result_sha256"] == hash_bytes(exact_life)
            && ctx["plan_sha256"] == hash_bytes(exact_config)
            && ctx["runtime_sha256"] == hash_field(exact_config, "runtime")?,
    )?;
    let updates = life["update_receipts"].as_array().ok_or_else(refused)?;
    need(
        updates.len() == 3
            && updates.iter().enumerate().all(|(index, u)| {
                u["optimizer_steps"] == index + 1
                    && u["global_loss_mean"].as_f64().is_some_and(f64::is_finite)
                    && u["global_episodes"] == 2
                    && u["world_size"] == 1
                    && u["global_supervised_tokens"]
                        .as_u64()
                        .is_some_and(|n| n > 0)
            }),
    )?;
    diagnostics(req, life)?;
    fields(&life["checkpoints"], &["boundary2", "final3"])?;
    fields(&h["published"], &["boundary2", "final3"])?;
    let mut total = 0u64;
    let mut identities = BTreeSet::new();
    for (label, step) in [("boundary2", 2), ("final3", 3)] {
        let ck = &life["checkpoints"][label];
        let published = &h["published"][label];
        let observed = &published["byte_observation"];
        let (id, objects, n) = reference(&published["reference"], ctx, step)?;
        need(
            ck["origin"] == "this-run"
                && ck["step"] == step
                && cursor(&ck["cursor"], step)
                && ck["manifest_sha256"] == objects[0]["sha256"]
                && ck["manifest_bytes"] == objects[0]["size_bytes"]
                && ck["payload_sha256"] == objects[1]["sha256"]
                && ck["payload_bytes"] == objects[1]["size_bytes"]
                && published["local_publication"] == true
                && published["reference_id"] == id
                && observed["schema"] == "backend-checkpoint-byte-observation/1"
                && observed["reference_id"] == id
                && observed["verified_objects"] == objects
                && observed["verified_bytes"] == n,
        )?;
        let tensor = text(ck, "tensor_sha256")?;
        lab_core::validate_digest(tensor)?;
        need(identities.insert(tensor) && ck["tensor_sha256"] != ctx["parent_sha256"])?;
        total = total.checked_add(n).ok_or_else(refused)?;
    }
    need(h["total_checkpoint_bytes"] == total)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_hosted_output(
    role: Role,
    output: &[u8],
    request: &[u8],
    parent_tensor_sha: &str,
    runtime_sha: &str,
    execution: &str,
    attempt: &str,
    publication_volume: &str,
) -> Result<(), LabError> {
    let (out, req) = (parse(output)?, parse(request)?);
    for v in [parent_tensor_sha, runtime_sha] {
        lab_core::validate_digest(v)?;
    }
    for v in [execution, attempt, publication_volume] {
        lab_core::validate_id(v)?;
    }
    let ctx = if role == Role::Writer {
        &out["checkpoint_handoff"]["context"]
    } else {
        &req["expected_context"]
    };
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
    need(
        req["route"] == "pinned_pretrained"
            && ctx["volume"] == publication_volume
            && ctx["data_sha256"] == DATA
            && ctx["parent_sha256"] == parent_tensor_sha
            && ctx["runtime_sha256"] == runtime_sha,
    )?;
    let step = match role {
        Role::Writer => {
            need(
                hash_bytes(request) == WRITER
                    && ctx["execution_id"] == execution
                    && ctx["attempt_id"] == attempt,
            )?;
            return writer_check(&req, &out, output, ctx);
        }
        Role::ReadUpdate2 => 2,
        Role::ReadUpdate3 => 3,
        _ => return Err(refused()),
    };
    let r = &out["reader"];
    construction(&req, r)?;
    let sha = hash_bytes(request);
    let (id, objects, n) = reference(&req["reference"], ctx, step)?;
    let invocation = clean_root(text(&out, "invocation")?)?;
    let root = clean_root(text(&req, "materialized_root")?)?;
    let orig = &out["origin"];
    let cfg = raw_field(request, "lifecycle_config")?;
    need(
        req["schema"] == "language-checkpoint-reader/1"
            && req["bindings"]["initial_model_sha256"] == parent_tensor_sha
            && ctx["plan_sha256"] == hash_bytes(cfg)
            && ctx["runtime_sha256"] == hash_field(cfg, "runtime")?
            && out["schema"] == "language-reader-supervision/1"
            && out["consumed"] == true
            && out["fresh_process"] == true
            && out["process_exit_code"] == 0
            && out["retry_authorized"] == false
            && out["request_sha256"] == sha
            && orig["schema"] == "language-reader-origin/1"
            && orig["installed"] == true
            && orig["request_sha256"] == sha
            && orig["source_sha256"] == out["source_sha256"]
            && hash_plain(&orig["source_sha256"])? == SUPERVISOR_SOURCES
            && out["reader_receipt_sha256"] == hash_field(output, "reader")?
            && r["schema"] == "language-checkpoint-load-observation/1"
            && r["request_sha256"] == sha
            && r["route"] == "pinned_pretrained"
            && r["execution_profile"] == GPU
            && r["model_scope"] == "complete NativeModel"
            && r["context"] == *ctx
            && r["runtime_sha256"] == runtime_sha
            && r["source_sha256"] == req["source_sha256"]
            && hash_plain(&r["source_sha256"])? == READER_SOURCES
            && r["reader_pid"].as_u64().is_some_and(|n| n > 0)
            && r["reader_pid"] == orig["reader_pid"]
            && r["completed_updates"] == step
            && cursor(&r["cursor"], step)
            && r["byte_verified"] == true
            && r["model_loaded"] == true
            && r["optimizer_loaded"] == true
            && r["retained_rng_loaded"] == true
            && r["reference_id"] == id
            && r["verified_bytes"] == n
            && r["verified_objects"] == objects
            && req["max_total_bytes"]
                .as_u64()
                .is_some_and(|max| n <= max && max <= 1 << 40)
            && r["tensor_sha256"] == req["tensor_sha256"]
            && r["tensor_sha256"] != parent_tensor_sha
            && r["materialization"]["reference_id"] == id
            && r["materialization"]["manifest_sha256"] == objects[0]["sha256"]
            && r["materialization"]["path"] == req["materialized_root"]
            && root == invocation.join("materialized")
            && invocation.ends_with(Path::new(execution).join(attempt))
            && execution != text(ctx, "execution_id")?
            && attempt != text(ctx, "attempt_id")?,
    )?;
    lab_core::validate_digest(text(r, "tensor_sha256")?)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hosted_output_reference_checks_sizes_roles_and_byte_identity() {
        let ctx = serde_json::json!({"execution_id":"w","attempt_id":"a","volume":"v","parent_sha256":"1".repeat(64),"plan_sha256":"2".repeat(64),"data_sha256":DATA,"runtime_sha256":"4".repeat(64)});
        let mut rf = ctx.clone();
        rf["schema"] = "backend-checkpoint-joint/1".into();
        rf["backend"] = "modal-volume".into();
        rf["completed_updates"] = 2.into();
        rf["objects"] = serde_json::json!([{"sha256":"b".repeat(64),"role":"payload","size_bytes":41},{"sha256":"a".repeat(64),"role":"manifest","size_bytes":5}]);
        let (id, objects, total) = reference(&rf, &ctx, 2).unwrap();
        assert_eq!(total, 46);
        assert_eq!(objects[0]["role"], "manifest");
        assert!(reference(&rf, &ctx, 3).is_err());
        rf["objects"][0]["size_bytes"] = 40.into();
        assert_ne!(id, reference(&rf, &ctx, 2).unwrap().0);
        rf["objects"][0]["role"] = "manifest".into();
        assert!(reference(&rf, &ctx, 2).is_err());
    }
    #[test]
    #[ignore = "requires the public offline writer/reader qualification corpus"]
    fn hosted_output_qualification_original_shapes() {
        let dir =
            std::path::PathBuf::from(std::env::var_os("OLMO_NUMERICAL_OUTPUT_CORPUS").unwrap());
        for (label, role) in [
            ("writer", Role::Writer),
            ("boundary2", Role::ReadUpdate2),
            ("final3", Role::ReadUpdate3),
        ] {
            let out = std::fs::read(dir.join(format!("{label}.result"))).unwrap();
            let req = std::fs::read(dir.join(format!("{label}.request"))).unwrap();
            let ov = parse(&out).unwrap();
            let rv = parse(&req).unwrap();
            let ctx = if role == Role::Writer {
                &ov["checkpoint_handoff"]["context"]
            } else {
                &rv["expected_context"]
            };
            let (ex, att) = if role == Role::Writer {
                (
                    ctx["execution_id"].as_str().unwrap(),
                    ctx["attempt_id"].as_str().unwrap(),
                )
            } else {
                let p = Path::new(ov["invocation"].as_str().unwrap());
                (
                    p.parent().unwrap().file_name().unwrap().to_str().unwrap(),
                    p.file_name().unwrap().to_str().unwrap(),
                )
            };
            let check = |o: &[u8], q: &[u8], exec: &str, attempt: &str| {
                verify_hosted_output(
                    role,
                    o,
                    q,
                    ctx["parent_sha256"].as_str().unwrap(),
                    ctx["runtime_sha256"].as_str().unwrap(),
                    exec,
                    attempt,
                    ctx["volume"].as_str().unwrap(),
                )
            };
            check(&out, &req, ex, att).unwrap_or_else(|e| panic!("{label}: {e:?}"));
            assert!(check(&out, &req, ex, "unrelated-attempt").is_err());
            if role != Role::Writer {
                let bad = String::from_utf8(out.clone())
                    .unwrap()
                    .replace("\"optimizer_loaded\":true", "\"optimizer_loaded\":false");
                assert!(check(bad.as_bytes(), &req, ex, att).is_err());
                assert!(check(
                    &out,
                    &req,
                    ctx["execution_id"].as_str().unwrap(),
                    ctx["attempt_id"].as_str().unwrap()
                )
                .is_err());
            } else {
                assert!(check(
                    &std::fs::read(dir.join("real-cpu.result")).unwrap(),
                    &req,
                    ex,
                    att
                )
                .is_err());
            }
        }
    }
}
