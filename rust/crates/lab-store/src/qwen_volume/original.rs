//! Verify a manager-selected original from the named Mac transport. Account checks
//! are that transport's attestation; provider-returned volume IDs are decoded here.
use super::*;
use crate::sandbox::stdout::{field, Field};
use base64::{engine::general_purpose::STANDARD, Engine};

const NAME: &str = "1sesh-catechism-qwen25-7b-a09a3545-alpha-01";
fn text<'a>(v: &'a Value, k: &str) -> Result<&'a str, LabError> {
    v[k].as_str()
        .ok_or_else(|| storage("missing volume original field"))
}
fn check_pin(v: &Value, k: &str) -> Result<(), LabError> {
    lab_core::validate_digest(text(v, k)?)
}
fn raw(v: &Value, k: &str) -> Result<Vec<u8>, LabError> {
    let s = text(v, k)?;
    need(s.len() <= 32768)?;
    let b = STANDARD.decode(s).map_err(storage)?;
    need(STANDARD.encode(&b) == s)?;
    Ok(b)
}
fn query(create: bool) -> Vec<u8> {
    let mut x = Vec::new();
    crate::sandbox::proto_bytes(&mut x, 1, NAME.as_bytes());
    crate::sandbox::proto_bytes(&mut x, 3, b"main");
    if create {
        x.extend([32, 2]);
    }
    x.extend([48, 2]);
    x
}
fn not_found(v: &Value) -> Result<(), LabError> {
    let q = raw(v, "request_b64")?;
    need(
        q == query(false)
            && v["grpc_status"] == 5
            && matches!(v["terminal_source"].as_str(), Some("headers" | "trailers")),
    )
}
fn named(mut b: &[u8], id: &str) -> Result<(), LabError> {
    let (mut observed_id, mut version, mut metadata) = (None, None, None);
    while !b.is_empty() {
        match field(&mut b)? {
            (1, Field::Bytes(v)) if observed_id.is_none() => observed_id = Some(v),
            (2, Field::Int(v)) if version.is_none() => version = Some(v),
            (3, Field::Bytes(v)) if metadata.is_none() => metadata = Some(v),
            (1..=3, _) => return Err(storage("ambiguous volume identity field")),
            _ => {}
        }
    }
    let mut m = metadata.ok_or_else(|| storage("volume metadata missing"))?;
    let (mut mv, mut name) = (None, None);
    while !m.is_empty() {
        match field(&mut m)? {
            (1, Field::Int(x)) if mv.is_none() => mv = Some(x),
            (2, Field::Bytes(x)) if name.is_none() => name = Some(x),
            (1 | 2, _) => return Err(storage("ambiguous volume metadata field")),
            _ => {}
        }
    }
    need(
        observed_id == Some(id.as_bytes())
            && matches!(version, None | Some(0 | 2))
            && mv == Some(2)
            && name == Some(NAME.as_bytes()),
    )
}
fn verify_seed(obs: &Value, ticket: &Value, volume: &str) -> Result<(), LabError> {
    let selection = Op::Seed.selection()?;
    let manifest = selection["files"]
        .as_array()
        .ok_or_else(|| storage("invalid selection"))?;
    let files = obs["files"]
        .as_array()
        .ok_or_else(|| storage("missing file receipts"))?;
    need(files.len() == manifest.len() && obs["mounted_content_verified"] == false)?;
    let mut listing = BTreeMap::new();
    for (r, f) in manifest.iter().zip(files) {
        let size = r["size_bytes"]
            .as_u64()
            .ok_or_else(|| storage("unexpected manifest size"))?;
        let name = text(r, "path")?;
        need(
            f["input"]
                == json!({"ticket_sha256":core::digest(ticket)?,"volume_id":volume,"manifest_sha256":core::MANIFEST,
      "path":name,"mode":292,"sha256":r["sha256"],"size_bytes":size}),
        )?;
        match text(f, "disposition")? {
            "provider_publication_ack" => {
                let blocks = f["requested_blocks"]
                    .as_u64()
                    .ok_or_else(|| storage("missing block count"))?;
                let bytes = f["requested_bytes"]
                    .as_u64()
                    .ok_or_else(|| storage("missing requested bytes"))?;
                need(
                    f["response_b64"] == ""
                        && blocks <= size.div_ceil(8 * 1024 * 1024)
                        && bytes <= size
                        && (blocks == 0) == (bytes == 0),
                )?;
                check_pin(f, "last_request_sha256")?;
            }
            "original_file_recovered_by_content" => {
                let read = &f["readback"];
                need(read["sha256"] == r["sha256"] && read["size_bytes"] == size)?;
                check_pin(read, "response_sha256")?;
            }
            _ => return Err(storage("unsupported publication evidence")),
        }
        listing.insert(name.to_string(), size);
    }
    let listed = &obs["listing"];
    need(listed["files"] == json!(listing))?;
    check_pin(listed, "request_sha256")?;
    let frames = listed["response_sha256"]
        .as_array()
        .ok_or_else(|| storage("missing listing receipts"))?;
    need((1..=16).contains(&frames.len()))?;
    for f in frames {
        lab_core::validate_digest(f.as_str().unwrap_or_default())?
    }
    Ok(())
}

pub(super) fn verify(op: Op, bytes: &[u8], ticket: &Value) -> Result<core::Observation, LabError> {
    need(!bytes.is_empty() && bytes.len() <= 1024 * 1024)?;
    let v = lab_core::decode_record_json(bytes)?;
    need(
        lab_core::canonical_record_bytes(&v)? == bytes
            && v.as_object().is_some_and(|o| o.len() == 11)
            && v["schema"] == "qwen-asset-volume-operation-original/1"
            && v["ticket_sha256"] == core::digest(ticket)?,
    )?;
    for k in [
        "operation",
        "selection_sha256",
        "execution_id",
        "attempt_id",
        "consumption",
        "retire_at_unix_seconds",
    ] {
        need(v[k] == ticket[k])?;
    }
    let account = &v["account"];
    check_pin(account, "response_sha256")?;
    let ws = text(account, "workspace_id")?;
    let prof = text(account, "profile")?;
    need(
        lab_core::operator_identity::matches_historical_or_fixture_workspace(ws)
            && lab_core::operator_identity::matches_historical_or_fixture_profile(prof)
            && ws == ticket["workspace_id"]
            && prof == ticket["profile"]
            && account
                == &json!({"workspace_id":ws,"profile":prof,"client_reference_sha256":core::CLIENT,"response_sha256":account["response_sha256"]}),
    )?;
    let id = text(&v, "volume_id")?;
    need(core::original_id(id) && (op == Op::Create || ticket["volume_id"] == id))?;
    let obs = &v["observation"];
    match op {
        Op::Create => {
            not_found(&obs["before_create"])?;
            let first = &obs["creation"];
            let after = &obs["lookup"];
            need(
                raw(first, "request_b64")? == query(true)
                    && raw(after, "request_b64")? == query(false),
            )?;
            named(&raw(first, "response_b64")?, id)?;
            named(&raw(after, "response_b64")?, id)?;
            if first.get("stream_complete").is_some() {
                need(
                    first["stream_complete"] == false
                        && obs["disposition"] == "matching_original_provider_id_after_lost_ack",
                )?;
            } else {
                need(
                    first["observed_unix_seconds"].as_u64().is_some_and(|t| {
                        t > 0 && t <= ticket["valid_until_unix_seconds"].as_u64().unwrap_or(0)
                    }) && obs.get("disposition").is_none(),
                )?;
            }
        }
        Op::Seed => verify_seed(obs, ticket, id)?,
        Op::Retire => {
            let deletion = &obs["deletion"];
            let mut remove = vec![];
            crate::sandbox::proto_bytes(&mut remove, 1, id.as_bytes());
            need(
                raw(deletion, "request_b64")? == remove
                    && raw(deletion, "response_b64")?.is_empty()
                    && obs["consumer_fence"] == ticket["consumer_fence"],
            )?;
            not_found(&obs["lookup"])?;
        }
    }
    Ok(core::Observation {
        volume_id: id.into(),
        original_sha256: sagrada_lab::sha256(bytes),
        original_bytes: bytes.len() as u64,
    })
}
