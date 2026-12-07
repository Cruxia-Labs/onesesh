//! Read-only classification of the legacy sender's first config PATCH.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const COUNT: usize = 5;
const CONFIG_BYTES: u64 = 9816;
const CONFIG: &str = "4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7";
type Journal = BTreeMap<String, Vec<u8>>;

fn names() -> BTreeSet<String> {
    let mut names: BTreeSet<_> = ["prepared.json", "accepted.json", "report.json"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    for i in 1..=COUNT {
        names.insert(format!("{i:04}-request.json"));
        names.insert(format!("{i:04}-response.json"));
    }
    names
}

#[cfg(target_os = "linux")]
fn check_inventory(dir: &File, expected: &BTreeSet<String>) -> Result<(), LabError> {
    // Iterate the same opened directory as openat, even if its pathname changes.
    let entries =
        std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(storage)?;
    let mut remaining = expected.clone();
    for entry in entries {
        let name = entry
            .map_err(storage)?
            .file_name()
            .into_string()
            .map_err(|_| refused())?;
        need(remaining.remove(&name))?;
    }
    need(remaining.is_empty())
}

#[cfg(target_os = "linux")]
fn files(operation: &str) -> Result<Journal, LabError> {
    let dir = journal(operation)?;
    let expected = names();
    check_inventory(&dir, &expected)?;
    let mut originals = Journal::new();
    for name in &expected {
        let limit = if name.ends_with("-response.json") {
            MAX_HTTP
        } else {
            65536
        };
        originals.insert(name.clone(), read(&dir, name, limit)?);
    }
    check_inventory(&dir, &expected)?;
    Ok(originals)
}

fn reference(raw: &[u8]) -> Reference {
    Reference {
        sha256: registry_policy::hash(raw),
        size_bytes: raw.len() as u64,
    }
}

fn classify(
    protocol: Protocol,
    prepared: &[u8],
    consumed: &crate::Receipt,
    released: &[u8],
    final_packet: &Value,
    bound: u64,
    files: &Journal,
) -> Result<Value, LabError> {
    need(
        protocol == Protocol::Legacy
            && registry_oci_wire::Prepared::parse(prepared)?.protocol()? == protocol
            && registry_oci_wire::release(prepared, consumed)? == released
            && files.keys().eq(names().iter())
            && files["prepared.json"] == prepared
            && files["accepted.json"] == released,
    )?;
    registry_oci_wire::verify_report(final_packet, prepared, released, bound)?;
    let mut report = final_packet.clone();
    report
        .as_object_mut()
        .ok_or_else(refused)?
        .remove("private_report");
    need(
        files["report.json"] == record(&report)?
            && report["outcome"] == "unknown"
            && report["request_count"] == COUNT
            && report["readback_candidate"] == false,
    )?;

    let mut prior = registry_policy::hash(released);
    let mut pairs = Vec::with_capacity(COUNT);
    let mut exchanges = Vec::with_capacity(COUNT);
    for i in 1..=COUNT {
        let req = &files[&format!("{i:04}-request.json")];
        let res = &files[&format!("{i:04}-response.json")];
        let x = Exchange {
            request: reference(req),
            response: reference(res),
        };
        let pair = packet(
            &|r| {
                if r == &x.request {
                    Ok(req.clone())
                } else if r == &x.response {
                    Ok(res.clone())
                } else {
                    Err(refused())
                }
            },
            &x,
            &prior,
        )?;
        prior = x.response.sha256.clone();
        exchanges.push(x);
        pairs.push(pair);
    }
    need(report["last_response_or_release_sha256"] == prior)?;
    let empty = registry_policy::hash(b"");
    for (p, target) in pairs.iter().zip([
        path(&format!("sha256-{MANIFEST}")),
        path(&format!("sha256:{MANIFEST}")),
    ]) {
        check_req(p, "GET", &target, json!({"Accept":MEDIA}), 0, &empty)?;
        let error: Value = serde_json::from_slice(&p.body).map_err(|_| refused())?;
        need(
            p.response.status == 404
                && error["errors"]
                    .as_array()
                    .is_some_and(|e| e.len() == 1 && e[0]["code"] == "MANIFEST_UNKNOWN"),
        )?;
    }
    check_req(
        &pairs[2],
        "HEAD",
        &format!("{BASE}blobs/sha256:{CONFIG}"),
        json!({}),
        0,
        &empty,
    )?;
    need(pairs[2].response.status == 404)?;
    check_req(
        &pairs[3],
        "POST",
        &format!("{BASE}blobs/uploads/"),
        json!({}),
        0,
        &empty,
    )?;
    need(pairs[3].response.status == 202)?;
    let session = upload_location(&pairs[3].response)?;
    let last = &pairs[4];
    check_req(
        last,
        "PATCH",
        &session,
        json!({"Content-Type":"application/octet-stream","Content-Range":"0-9815"}),
        CONFIG_BYTES,
        CONFIG,
    )?;
    // The immutable legacy sender accepts only 202 after PATCH. This exact ECR
    // response acknowledges a range on the still-open session, without a blob PUT.
    need(last.response.status == 201)?;
    patch_location(Protocol::Ecr, last, &session, CONFIG_BYTES - 1)?;
    Ok(json!({
        "schema":"olmo-oci-legacy-stopped-transfer/1", "outcome":"stopped_before_manifest_put",
        "initial_tag_and_digest_absent":true, "archive_manifest_sha256":MANIFEST,
        "config_sha256":CONFIG, "acknowledged_config_bytes":CONFIG_BYTES,
        "upload_session_path_sha256":registry_policy::hash(session.as_bytes()), "request_count":COUNT,
        "completed_blob_puts":0, "manifest_puts":0, "prepared_sha256":registry_policy::hash(prepared),
        "release_sha256":registry_policy::hash(released),"terminal_report_sha256":registry_policy::hash(&files["report.json"]),
        "exchanges":exchanges, "charge_status":"unresolved","financial_authority":false,"automatic_retry":false
    }))
}

struct Anchors {
    protocol: Protocol,
    prepared: Vec<u8>,
    released: Vec<u8>,
    terminal: Value,
    terminal_sha256: String,
    consumed: crate::Receipt,
    operation: String,
    sender: String,
    bound: u64,
}

fn anchors(
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
    obs: &ar::Observation,
) -> Result<Anchors, LabError> {
    need(obs.outcome == ar::Outcome::Unknown && obs.read_id.is_none())?;
    let indexed = reader
        .entity(&ar::original_observation_key(&obs.attempt_id)?)?
        .ok_or_else(refused)?;
    let indexed: ar::Observation = serde_json::from_value(indexed.data).map_err(storage)?;
    need(indexed == *obs && ar::observation(reader, &obs.observation_id)? == *obs)?;
    let raw = original(archives, &obs.receipt)?;
    verify_native_observation(obs, &raw, archives, artifacts, reader)?;
    let native: NativeObservation = object(&raw)?;
    let origin: Origin = object(&original(archives, &native.consumed_origin)?)?;
    let start = origin.start.ok_or_else(refused)?;
    let (_, ex) = ex::execution(reader, &obs.execution_id)?;
    let selected: ar::Instrument =
        object(&artifacts.read(&ex.instrument_sha256).map_err(storage)?)?;
    let protocol = registry_oci_wire::check_declaration(&selected.purpose.declaration)?;
    need(protocol == Protocol::Legacy)?;
    let channel: registry_oci_wire::Observation =
        object(&original(archives, &native.channel_result)?)?;
    let final_ref = channel.response.ok_or_else(refused)?;
    Ok(Anchors {
        protocol,
        prepared: original(archives, &start.preparation)?,
        released: original(archives, &channel.release)?,
        terminal: object(&original(archives, &final_ref)?)?,
        terminal_sha256: final_ref.sha256,
        consumed: native.consumed_receipt,
        operation: start.operation_id,
        sender: selected.purpose.declaration.sender_source_sha256,
        bound: selected.maximum_response_bytes,
    })
}

impl Anchors {
    fn classify(&self, files: &Journal) -> Result<Value, LabError> {
        classify(
            self.protocol,
            &self.prepared,
            &self.consumed,
            &self.released,
            &self.terminal,
            self.bound,
            files,
        )
    }
}

// Retain original bytes in one bounded private object. Replaying the event
// reconstructs its facts from this object and the original native evidence.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Retained {
    profile: String,
    original_observation_id: String,
    original_receipt: Reference,
    journal_base64: BTreeMap<String, String>,
}
impl Retained {
    fn capture(
        obs: &ar::Observation,
        material: &Anchors,
        files: &Journal,
    ) -> Result<Vec<u8>, LabError> {
        material.classify(files)?;
        let value = Self {
            profile: "olmo-oci-retained-legacy-stop/1".into(),
            original_observation_id: obs.observation_id.clone(),
            original_receipt: obs.receipt.clone(),
            journal_base64: files
                .iter()
                .map(|(n, b)| (n.clone(), B64.encode(b)))
                .collect(),
        };
        let raw = record(&value)?;
        need(raw.len() <= MAX)?;
        Ok(raw)
    }
    fn verify(&self, obs: &ar::Observation, material: &Anchors) -> Result<(), LabError> {
        need(
            self.profile == "olmo-oci-retained-legacy-stop/1"
                && self.original_observation_id == obs.observation_id
                && self.original_receipt == obs.receipt
                && self.journal_base64.keys().eq(names().iter()),
        )?;
        let mut files = Journal::new();
        for (name, value) in &self.journal_base64 {
            let raw = B64.decode(value).map_err(|_| refused())?;
            need(B64.encode(&raw) == *value)?;
            files.insert(name.clone(), raw);
        }
        material.classify(&files)?;
        Ok(())
    }
}

pub(in crate::admin_registry_execution) fn verify_retirement(
    command: &Envelope,
    observation: &str,
    receipt: &Reference,
    archives: &ArchiveStore,
    artifacts: &ArtifactStore,
    reader: &impl StateReader,
) -> Result<(), LabError> {
    need(command.command_type == "admin_registry.retire_partial")?;
    let obs = ar::observation(reader, observation)?;
    need(
        command.payload
            == json!({"attempt_id":obs.attempt_id,"original_observation_id":observation}),
    )?;
    let material = anchors(reader, artifacts, archives, &obs)?;
    let proof: Retained = object(&original(archives, receipt)?)?;
    proof.verify(&obs, &material)
}

pub enum RetirementAdmission {
    Retained(crate::Receipt),
    Pending(Retirement),
}
pub struct Retirement {
    snapshot: RegistrySnapshot,
    obs: ar::Observation,
    material: Anchors,
}
#[cfg(target_os = "linux")]
impl Retirement {
    pub fn verify(self) -> Result<VerifiedRegistryCommand, LabError> {
        let snapshot = self.snapshot;
        snapshot.source.check()?;
        let bytes =
            Retained::capture(&self.obs, &self.material, &files(&self.material.operation)?)?;
        let receipt = retain(&snapshot.archives, &bytes)?;
        let source = snapshot.source.retain(&snapshot.archives)?;
        let evidence = ar::Evidence::RetirePartial {
            original_observation_id: self.obs.observation_id,
            receipt,
        };
        snapshot.finish(
            ex::Evidence::AdminRegistry { evidence },
            source,
            None,
            None,
            None,
            Instant::now() + Duration::from_secs(30),
        )
    }
}
#[cfg(target_os = "linux")]
impl Store {
    /// Only the native administrative owner can construct a pending disposition.
    /// The input contains CAS selectors; original evidence is always reopened here.
    pub fn registry_retirement_admission(
        &self,
        command: &Envelope,
    ) -> Result<RetirementAdmission, LabError> {
        need(command.command_type == "admin_registry.retire_partial")?;
        lab_core::validate_envelope(command)?;
        ar::validate(command)?;
        let runtime = self
            .administrative_runtime
            .as_ref()
            .ok_or_else(refused)?
            .clone();
        runtime.check_store(self)?;
        if let Some(r) = self.receipt(&command.command_id)? {
            need(r.request_hash == request_hash(command)?)?;
            return Ok(RetirementAdmission::Retained(r));
        }
        let attempt = command.payload["attempt_id"].as_str().ok_or_else(refused)?;
        let (obs, _) = indexed_observation(&self.connection, attempt)?;
        need(command.payload["original_observation_id"] == obs.observation_id)?;
        let material = anchors(
            &SqlReader(&self.connection),
            &self.artifacts,
            &self.private_archives,
            &obs,
        )?;
        need(self.receipt(&obs.consumption_command_id)?.as_ref() == Some(&material.consumed))?;
        let snapshot = RegistrySnapshot {
            command: command.clone(),
            generation: self.info()?.generation,
            source: Source::Loaded(runtime),
            artifacts: self.artifacts.clone(),
            archives: self.private_archives.clone(),
            inputs: ex::Inputs::StateOnly,
            active: None,
            pause_intent_epoch: None,
            archive_root: self.private_archives.root().into(),
            report: None,
        };
        Ok(RetirementAdmission::Pending(Retirement {
            snapshot,
            obs,
            material,
        }))
    }

    /// Verify the indexed original and its bounded private journal without a write.
    pub fn read_olmo_stopped_registry_source(
        path: &Path,
        generation: &str,
        attempt_id: &str,
    ) -> Result<Value, LabError> {
        verified_registry_snapshot(path, generation, |conn, artifacts, archives| {
            let (obs, indexed) = indexed_observation(conn, attempt_id)?;
            let material = anchors(&SqlReader(conn), artifacts, archives, &obs)?;
            need(
                crate::read_receipt(conn, &obs.consumption_command_id)?.as_ref()
                    == Some(&material.consumed),
            )?;
            let mut proof = material.classify(&files(&material.operation)?)?;
            proof["generation"] = json!(generation);
            proof["execution_id"] = json!(obs.execution_id);
            proof["attempt_id"] = json!(obs.attempt_id);
            proof["original_observation_id"] = json!(obs.observation_id);
            proof["original_receipt_sha256"] = json!(obs.receipt.sha256);
            proof["indexed_sequence"] = json!(indexed.sequence);
            proof["consumption_command_id"] = json!(material.consumed.command_id);
            proof["consumption_request_sha256"] = json!(material.consumed.request_hash);
            proof["consumption_sequence"] = json!(material.consumed.sequence);
            proof["operation_sha256"] = json!(material.operation);
            proof["terminal_packet_sha256"] = json!(material.terminal_sha256);
            proof["sender_sha256"] = json!(material.sender);
            Ok(proof)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (Journal, Vec<u8>, Vec<u8>, crate::Receipt, Value) {
        let fx: Value = serde_json::from_slice(include_bytes!(
            "../tests/fixtures/olmo_oci_legacy_stopped_loopback_v1.json"
        ))
        .unwrap();
        assert_eq!(fx["scope"], "local_linux_legacy_stop_fixture");
        assert_eq!(fx["native_consumption_simulated"], true);
        assert_eq!(fx["cloud_calls"], 0);
        assert_eq!(
            fx["sender_sha256"],
            registry_policy::hash(Protocol::Legacy.source().as_bytes())
        );
        let files: Journal = fx["fixture_originals"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), B64.decode(v.as_str().unwrap()).unwrap()))
            .collect();
        let mut c = fx["consumption"].clone();
        c["outcome"] = json!({});
        let consumed = serde_json::from_value(c).unwrap();
        let prepared = files["prepared.json"].clone();
        let release = files["accepted.json"].clone();
        (files, prepared, release, consumed, fx["report"].clone())
    }

    #[test]
    fn retired_evidence_reopens_all_originals_without_the_operation_directory() {
        let (files, prepared, released, consumed, terminal) = fixture();
        let obs = ar::Observation {
            observation_id: "generated-original".into(),
            execution_id: "execution".into(),
            attempt_id: "attempt".into(),
            worker_id: "worker".into(),
            consumption_command_id: consumed.command_id.clone(),
            request_sha256: "a".repeat(64),
            enrollment_id: "b".repeat(64),
            receipt: reference(b"generated native receipt"),
            outcome: ar::Outcome::Unknown,
            read_id: None,
        };
        let material = Anchors {
            protocol: Protocol::Legacy,
            prepared,
            released,
            consumed,
            terminal,
            terminal_sha256: String::new(),
            operation: String::new(),
            sender: String::new(),
            bound: 65536,
        };
        let mut saved: Retained =
            object(&Retained::capture(&obs, &material, &files).unwrap()).unwrap();
        drop(files);
        assert!(saved.verify(&obs, &material).is_ok());
        let mut changed = obs.clone();
        changed.receipt = reference(b"another indexed observation");
        assert!(saved.verify(&changed, &material).is_err());
        let another = ar::Observation {
            observation_id: "other".into(),
            ..obs.clone()
        };
        assert!(saved.verify(&another, &material).is_err());
        saved.journal_base64.remove("0005-response.json");
        assert!(saved.verify(&obs, &material).is_err());
    }

    #[test]
    fn stopped_original_authenticates_five_exchanges_and_only_classifies_this_sender() {
        let (files, prepared, release, consumed, report) = fixture();
        let proof = classify(
            Protocol::Legacy,
            &prepared,
            &consumed,
            &release,
            &report,
            65536,
            &files,
        )
        .unwrap();
        assert_eq!(proof["acknowledged_config_bytes"], 9816);
        assert_eq!(proof["request_count"], 5);
        assert_eq!(proof["manifest_puts"], 0);
        assert_eq!(proof["charge_status"], "unresolved");
        assert_eq!(proof["automatic_retry"], false);
        assert_eq!(proof["financial_authority"], false);
        assert!(classify(
            Protocol::Ecr,
            &prepared,
            &consumed,
            &release,
            &report,
            65536,
            &files
        )
        .is_err());
        let mut foreign = consumed.clone();
        foreign.sequence += 1;
        assert!(classify(
            Protocol::Legacy,
            &prepared,
            &foreign,
            &release,
            &report,
            65536,
            &files
        )
        .is_err());
        for name in names() {
            let mut missing = files.clone();
            missing.remove(&name);
            assert!(classify(
                Protocol::Legacy,
                &prepared,
                &consumed,
                &release,
                &report,
                65536,
                &missing
            )
            .is_err());
        }
        let mut trailing = files.clone();
        trailing.insert(
            "0006-request.json".into(),
            files["0005-request.json"].clone(),
        );
        assert!(classify(
            Protocol::Legacy,
            &prepared,
            &consumed,
            &release,
            &report,
            65536,
            &trailing
        )
        .is_err());

        let mut wrong = files.clone();
        let mut ack: Value = object(&wrong["0005-response.json"]).unwrap();
        ack["status"] = json!(202);
        let changed = record(&ack).unwrap();
        wrong.insert("0005-response.json".into(), changed.clone());
        assert!(classify(
            Protocol::Legacy,
            &prepared,
            &consumed,
            &release,
            &report,
            65536,
            &wrong
        )
        .is_err());
        // Even a newly anchored complete chain with an ordinary 202 cannot
        // explain a legacy stop on this chunk.
        let mut forged = report.clone();
        forged["last_response_or_release_sha256"] = json!(registry_policy::hash(&changed));
        forged.as_object_mut().unwrap().remove("private_report");
        let raw = record(&forged).unwrap();
        forged["private_report"] = json!({"name":"report.json","sha256":registry_policy::hash(&raw),"size_bytes":raw.len()});
        wrong.insert("report.json".into(), raw);
        assert!(classify(
            Protocol::Legacy,
            &prepared,
            &consumed,
            &release,
            &forged,
            65536,
            &wrong
        )
        .is_err());
    }
}
