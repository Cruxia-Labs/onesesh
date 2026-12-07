//! Original-linked, read-only adjudication of the corrected publisher's UNKNOWN.
//! The operator delivered the independently observed AWS response pair through a
//! fixed, protected read-only file. Neither the command nor replay supplies a path.
use super::*;
use std::collections::{BTreeMap, BTreeSet};

const COMMAND: &str = "admin_registry.reconcile_publication";
const ATTEMPT: &str =
    "oci-96632602c1304e2269223c3a7285fc294b69f23d5b15dba2304240a0eace2b8f-attempt";
const UNKNOWN: &str = ar::CORRECTED_UNKNOWN;
const PROFILE: &str = "olmo-corrected-publication-independent-ecr-read/1";
const COUNT: usize = 532;
const SOURCE: &str = "/var/lib/research-lab-olmo-corrected-ecr-readback.json";
const INPUT_MAX: usize = 32768;
const CHUNK: usize = 512 * 1024;
const ECR_PIN: &str = "b6a0398c92e4d18097f1c9614e6939c1245dcb5738c4ca2e1d5e5e8d730c611d";
const ECR_SIZE: usize = 4931;
const REQUEST_IDS: [&str; 2] = [
    "323297a8-f5f9-4aca-bb00-0781f52c3c03", // attended tag request
    "9eda62e6-cecf-41eb-90e9-2c8b6ea180dd", // attended digest request
];
const SENDER_TAG_DATE: &str = "Tue, 24 Nov 2026 20:15:20 GMT";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Adoption {
    profile: String,
    original_observation_id: String,
    original_receipt: Reference,
    independent_ecr: Reference,
    journal_chunks: Vec<Reference>,
}

// The exact received AWS SDK original is independently selected. No HTTP
// response fields or local prepared facts alone may authenticate its source.
fn manifest_from_aws(raw: &[u8]) -> Result<Vec<u8>, LabError> {
    need(raw.len() == ECR_SIZE && registry_policy::hash(raw) == ECR_PIN)?;
    compare_aws(raw)
}

fn compare_aws(raw: &[u8]) -> Result<Vec<u8>, LabError> {
    need(raw.len() <= INPUT_MAX)?;
    let value = lab_core::decode_record_json(raw)?;
    let rows = value
        .as_array()
        .filter(|r| r.len() == 2)
        .ok_or_else(refused)?;
    let mut result = Vec::new();
    let tag = format!("sha256-{MANIFEST}");
    let digest = format!("sha256:{MANIFEST}");
    for (index, row) in rows.iter().enumerate() {
        let meta = &row["ResponseMetadata"];
        let request = meta["RequestId"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(refused)?;
        let head = &meta["HTTPHeaders"];
        need(
            meta["HTTPStatusCode"] == 200
                && meta["RetryAttempts"] == 0
                && head["x-amzn-requestid"] == request
                && request == REQUEST_IDS[index]
                && head["date"] == "Tue, 24 Nov 2026 20:19:20 GMT"
                && row["failures"].as_array().is_some_and(|v| v.is_empty()),
        )?;
        let images = row["images"]
            .as_array()
            .filter(|v| v.len() == 1)
            .ok_or_else(refused)?;
        let image = &images[0];
        let id = &image["imageId"];
        need(
            image["registryId"] == "005535963664"
                && image["repositoryName"] == "research-lab-alpha-worker"
                && image["imageManifestMediaType"] == MEDIA
                && id["imageDigest"] == digest
                && id["imageTag"] == tag,
        )?;
        let manifest = image["imageManifest"]
            .as_str()
            .ok_or_else(refused)?
            .as_bytes();
        need(manifest.len() == 1661 && registry_policy::hash(manifest) == MANIFEST)?;
        if index == 0 {
            result = manifest.to_vec();
        } else {
            need(result == manifest)?;
        }
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn independent_original() -> Result<Vec<u8>, LabError> {
    let p = Path::new(SOURCE);
    need(p.canonicalize().map_err(storage)? == p)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(p)
        .map_err(storage)?;
    let meta = file.metadata().map_err(storage)?;
    need(
        meta.is_file()
            && meta.uid() == 0
            && meta.gid() == UID
            && meta.nlink() == 1
            && meta.mode() & 0o777 == 0o440
            && meta.len() == ECR_SIZE as u64
            && ECR_SIZE <= INPUT_MAX,
    )?;
    let mut raw = Vec::new();
    (&mut file)
        .take(INPUT_MAX as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(storage)?;
    Ok(raw)
}

struct Anchors {
    prepared: Vec<u8>,
    release: Reference,
    released: Vec<u8>,
    terminal: Value,
    operation: String,
    credential: String,
    consumed: crate::Receipt,
}

fn anchors(
    reader: &impl StateReader,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
    obs: &ar::Observation,
) -> Result<Anchors, LabError> {
    need(
        obs.attempt_id == ATTEMPT
            && obs.observation_id == UNKNOWN
            && obs.outcome == ar::Outcome::Unknown
            && obs.read_id.is_none()
            && ar::observation(reader, UNKNOWN)? == *obs,
    )?;
    let row = reader
        .entity(&ar::original_observation_key(ATTEMPT)?)?
        .ok_or_else(refused)?;
    need(row.version == 1 && serde_json::to_value(obs).map_err(storage)? == row.data)?;
    let raw = original(archives, &obs.receipt)?;
    verify_native_observation(obs, &raw, archives, artifacts, reader)?;
    let native: NativeObservation = object(&raw)?;
    let origin: Origin = object(&original(archives, &native.consumed_origin)?)?;
    let start = origin.start.ok_or_else(refused)?;
    let (_, ex) = ex::execution(reader, &obs.execution_id)?;
    let selected: ar::Instrument =
        object(&artifacts.read(&ex.instrument_sha256).map_err(storage)?)?;
    need(registry_oci_wire::check_declaration(&selected.purpose.declaration)? == Protocol::Ecr)?;
    let channel: registry_oci_wire::Observation =
        object(&original(archives, &native.channel_result)?)?;
    let terminal: Value = object(&original(
        archives,
        channel.response.as_ref().ok_or_else(refused)?,
    )?)?;
    let prepared = original(archives, &start.preparation)?;
    let released = original(archives, &channel.release)?;
    let packet = registry_oci_wire::Prepared::parse(&prepared)?;
    need(
        packet.protocol()? == Protocol::Ecr
            && released == registry_oci_wire::release(&prepared, &native.consumed_receipt)?,
    )?;
    registry_oci_wire::verify_report(
        &terminal,
        &prepared,
        &released,
        selected.maximum_response_bytes,
    )?;
    need(
        terminal["outcome"] == "unknown"
            && terminal["readback_candidate"] == false
            && terminal["request_count"] == COUNT,
    )?;
    Ok(Anchors {
        prepared,
        released,
        release: channel.release,
        terminal,
        operation: start.operation_id,
        credential: packet.prepare.credential_sha256,
        consumed: native.consumed_receipt,
    })
}

struct VerifiedRead {
    manifest: Vec<u8>,
    publish_date: String,
    credential: String,
}

fn reopen(
    receipt: &Reference,
    obs: &ar::Observation,
    reader: &impl StateReader,
    archives: &ArchiveStore,
    artifacts: &ArtifactStore,
) -> Result<VerifiedRead, LabError> {
    let a = anchors(reader, artifacts, archives, obs)?;
    let proof: Adoption = object(&original(archives, receipt)?)?;
    need(
        proof.profile == PROFILE
            && proof.original_observation_id == UNKNOWN
            && proof.original_receipt == obs.receipt
            && proof.independent_ecr.sha256 == ECR_PIN
            && proof.independent_ecr.size_bytes == ECR_SIZE as u64,
    )?;
    let manifest = manifest_from_aws(&original(archives, &proof.independent_ecr)?)?;
    let transcript = Transcript::replay(&proof.journal_chunks, |r| original(archives, r))?;
    let publish_date = transcript.verify(&a, &manifest)?;
    Ok(VerifiedRead {
        manifest,
        publish_date,
        credential: a.credential,
    })
}

fn check_command(command: &Envelope, id: &str) -> Result<(), LabError> {
    need(
        command.command_type == COMMAND
            && id == UNKNOWN
            && command.payload == json!({"attempt_id":ATTEMPT, "original_observation_id":UNKNOWN}),
    )
}

pub(in crate::admin_registry_execution) fn verify_reconciliation(
    command: &Envelope,
    id: &str,
    receipt: &Reference,
    manifest: &[u8],
    archives: &ArchiveStore,
    artifacts: &ArtifactStore,
    reader: &impl StateReader,
) -> Result<(), LabError> {
    check_command(command, id)?;
    let obs = ar::observation(reader, UNKNOWN)?;
    let verified = reopen(receipt, &obs, reader, archives, artifacts)?;
    need(verified.manifest == manifest)
}

struct PhysicalRead {
    aws: Vec<u8>,
    manifest: Vec<u8>,
    transcript: Transcript,
    publish_date: String,
}

#[cfg(target_os = "linux")]
impl Anchors {
    fn physical_read(&self) -> Result<PhysicalRead, LabError> {
        let aws = independent_original()?;
        let manifest = manifest_from_aws(&aws)?;
        let transcript = Transcript::capture(self)?;
        let publish_date = transcript.verify(self, &manifest)?;
        Ok(PhysicalRead { aws, manifest, transcript, publish_date })
    }
}

pub enum OciReconciliationAdmission {
    Retained(crate::Receipt),
    Pending(OciReconciliation),
}
pub struct OciReconciliation {
    snapshot: RegistrySnapshot,
    origin: ar::Observation,
    material: Anchors,
}
#[cfg(target_os = "linux")]
impl OciReconciliation {
    pub fn verify(self) -> Result<VerifiedRegistryCommand, LabError> {
        let snapshot = self.snapshot;
        snapshot.source.check()?;
        let PhysicalRead { aws, manifest, transcript, .. } = self.material.physical_read()?;
        let mut chunks = Vec::with_capacity(transcript.chunks.len());
        for chunk in &transcript.chunks {
            chunks.push(retain(&snapshot.archives, chunk)?);
        }
        let proof = Adoption {
            profile: PROFILE.into(),
            original_observation_id: UNKNOWN.into(),
            original_receipt: self.origin.receipt,
            independent_ecr: retain(&snapshot.archives, &aws)?,
            journal_chunks: chunks,
        };
        let evidence = ar::Evidence::ReconcilePublication {
            original_observation_id: UNKNOWN.into(),
            receipt: retain(&snapshot.archives, &record(&proof)?)?,
            readback_manifest: manifest,
        };
        let source = snapshot.source.retain(&snapshot.archives)?;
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
    /// Inspect the uncollected corrected attempt and all physical originals with
    /// the production verifiers. No receipt, archive object or authority is created.
    pub fn read_olmo_pending_registry_evidence(
        path: &Path, generation: &str, attempt_id: &str,
    ) -> Result<Value, LabError> {
        need(attempt_id == ATTEMPT)?;
        verified_registry_snapshot(path, generation, |conn, artifacts, archives| {
            let reader = SqlReader(conn);
            let (read, observation) = ar::reconciliation_ids(attempt_id)?;
            need(reader.entity(&format!("admin_registry_read:{read}"))?.is_none()
                && reader.entity(&format!("admin_registry_observation:{observation}"))?.is_none())?;
            let (origin, index) = indexed_observation(conn, attempt_id)?;
            let material = anchors(&reader, artifacts, archives, &origin)?;
            need(crate::read_receipt(conn, &origin.consumption_command_id)?.as_ref()
                == Some(&material.consumed))?;
            let physical = material.physical_read()?;
            let info = crate::read_info(conn)?;
            Ok(json!({"generation":generation, "sequence":info.sequence, "head":info.head,
                "original_observation_id":origin.observation_id, "original_sequence":index.sequence,
                "exchange_count":physical.transcript.refs.len(),"manifest_sha256":registry_policy::hash(&physical.manifest),
                "manifest_bytes":physical.manifest.len(), "independent_ecr_sha256":registry_policy::hash(&physical.aws),
                "sender_tag_http_date":physical.publish_date, "collection_committed":false}))
        })
    }

    pub fn capture_oci_reconciliation(
        &self,
        command: &Envelope,
    ) -> Result<OciReconciliationAdmission, LabError> {
        check_command(command, UNKNOWN)?;
        lab_core::validate_envelope(command)?;
        ar::validate(command)?;
        let runtime = self
            .administrative_runtime
            .as_ref()
            .ok_or_else(refused)?
            .clone();
        runtime.check_store(self)?;
        if let Some(receipt) = self.receipt(&command.command_id)? {
            need(receipt.request_hash == request_hash(command)?)?;
            return Ok(OciReconciliationAdmission::Retained(receipt));
        }
        let info = self.info()?;
        need(
            command
                .expected_head
                .as_ref()
                .is_none_or(|v| v == &info.head),
        )?;
        let reader = SqlReader(&self.connection);
        for (key, version) in &command.preconditions {
            need(reader.entity(key)?.map_or(0, |e| e.version) == *version)?;
        }
        let (read_id, observation_id) = ar::reconciliation_ids(ATTEMPT)?;
        need(
            reader
                .entity(&format!("admin_registry_read:{read_id}"))?
                .is_none()
                && reader
                    .entity(&format!("admin_registry_observation:{observation_id}"))?
                    .is_none(),
        )?;
        let (origin, _) = indexed_observation(&self.connection, ATTEMPT)?;
        let material = anchors(&reader, &self.artifacts, &self.private_archives, &origin)?;
        need(self.receipt(&origin.consumption_command_id)?.as_ref() == Some(&material.consumed))?;
        let snapshot = RegistrySnapshot {
            command: command.clone(),
            generation: info.generation,
            source: Source::Loaded(runtime),
            artifacts: self.artifacts.clone(),
            archives: self.private_archives.clone(),
            inputs: ex::Inputs::StateOnly,
            active: None,
            pause_intent_epoch: None,
            archive_root: self.private_archives.root().into(),
            report: None,
        };
        Ok(OciReconciliationAdmission::Pending(OciReconciliation {
            snapshot,
            origin,
            material,
        }))
    }
}

pub(super) fn source(
    conn: &rusqlite::Connection,
    artifacts: &ArtifactStore,
    archives: &ArchiveStore,
    obs: &ar::Observation,
) -> Result<crate::provisioning::PublishedRegistrySource, LabError> {
    need(obs.attempt_id == ATTEMPT && obs.observation_id == UNKNOWN)?;
    let reader = SqlReader(conn);
    let (_, oid) = ar::reconciliation_ids(ATTEMPT)?;
    let positive = ar::observation(&reader, &oid)?;
    ar::check_publication_lineage(&reader, ATTEMPT, &positive)?;
    let (sequence, command): (i64, String) = conn.query_row(
        "SELECT e.sequence,e.command_id FROM entities x JOIN events e ON e.sequence=x.updated_sequence WHERE x.key=?1",
        [format!("admin_registry_observation:{oid}")], |r| Ok((r.get(0)?, r.get(1)?))).map_err(storage)?;
    let seq = u64::try_from(sequence).map_err(|_| refused())?;
    let committed = crate::read_receipt(conn, &command)?.ok_or_else(refused)?;
    need(committed.sequence == seq)?;
    let verified = reopen(&positive.receipt, obs, &reader, archives, artifacts)?;
    Ok(crate::provisioning::PublishedRegistrySource {
        observation_id: oid,
        publication_receipt_sha256: positive.receipt.sha256,
        committed_sequence: seq,
        manifest_sha256: registry_policy::hash(&verified.manifest),
        push_credential_sha256: verified.credential,
        final_http_date: verified.publish_date,
    })
}

struct Transcript {
    refs: Vec<Exchange>,
    objects: BTreeMap<String, Vec<u8>>,
    // Compact binary frames allow the immutable archive to retain hundreds
    // of original exchanges without spending one object per HTTP message.
    chunks: Vec<Vec<u8>>,
    total: usize,
}
impl Transcript {
    fn new() -> Self {
        Self {
            refs: Vec::new(),
            objects: BTreeMap::new(),
            chunks: Vec::new(),
            total: 0,
        }
    }
    fn add(&mut self, raw: Vec<u8>, limit: usize) -> Result<Reference, LabError> {
        need(!raw.is_empty() && raw.len() <= limit && raw.len() + 4 <= CHUNK)?;
        self.total = self.total.checked_add(raw.len() + 4).ok_or_else(refused)?;
        need(self.total <= MAX_TOTAL)?;
        if self
            .chunks
            .last()
            .is_none_or(|b| b.len() + 4 + raw.len() > CHUNK)
        {
            self.chunks.push(Vec::new());
        }
        let chunk = self.chunks.last_mut().ok_or_else(refused)?;
        chunk.extend_from_slice(&(raw.len() as u32).to_be_bytes());
        chunk.extend_from_slice(&raw);
        let r = Reference {
            sha256: registry_policy::hash(&raw),
            size_bytes: raw.len() as u64,
        };
        self.objects.insert(r.sha256.clone(), raw);
        Ok(r)
    }
    fn append(&mut self, req: Vec<u8>, res: Vec<u8>) -> Result<(), LabError> {
        let request = self.add(req, 65536)?;
        let response = self.add(res, MAX_HTTP)?;
        self.refs.push(Exchange { request, response });
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn capture(a: &Anchors) -> Result<Self, LabError> {
        let dir = journal(&a.operation)?;
        Self::capture_dir(&dir, &a.prepared, &a.released, &a.terminal)
    }

    #[cfg(target_os = "linux")]
    fn capture_dir(dir: &File, prepared: &[u8], released: &[u8], terminal: &Value) -> Result<Self, LabError> {
        let mut names = BTreeSet::from([
            "prepared.json".to_string(),
            "accepted.json".to_string(),
            "report.json".to_string(),
        ]);
        for n in 1..=COUNT {
            names.insert(format!("{n:04}-request.json"));
            names.insert(format!("{n:04}-response.json"));
        }
        let inventory = || -> Result<(), LabError> {
            let entries =
                std::fs::read_dir(format!("/proc/self/fd/{}", dir.as_raw_fd())).map_err(storage)?;
            let mut remaining = names.clone();
            for entry in entries {
                let name = entry
                    .map_err(storage)?
                    .file_name()
                    .into_string()
                    .map_err(|_| refused())?;
                need(remaining.remove(&name))?;
            }
            need(remaining.is_empty())
        };
        inventory()?;
        let mut report = terminal.clone();
        let named = report.as_object_mut().ok_or_else(refused)?
            .remove("private_report").ok_or_else(refused)?;
        let raw = read(dir, "report.json", 65536)?;
        need(read(dir, "prepared.json", 65536)? == prepared
            && read(dir, "accepted.json", 65536)? == released
            && raw == record(&report)?
            && named == json!({"name":"report.json","sha256":registry_policy::hash(&raw),"size_bytes":raw.len()}))?;
        let mut result = Self::new();
        for n in 1..=COUNT {
            result.append(
                read(dir, &format!("{n:04}-request.json"), 65536)?,
                read(dir, &format!("{n:04}-response.json"), MAX_HTTP)?,
            )?;
        }
        inventory()?;
        Ok(result)
    }
    fn replay(
        chunks: &[Reference],
        get: impl Fn(&Reference) -> Result<Vec<u8>, LabError>,
    ) -> Result<Self, LabError> {
        need(!chunks.is_empty() && chunks.len() <= 2 * MAX_TOTAL / CHUNK + 2)?;
        let mut out = Self::new();
        let mut request = None;
        for reference in chunks {
            need(reference.size_bytes <= CHUNK as u64)?;
            let chunk = get(reference)?;
            let mut rest = chunk.as_slice();
            while !rest.is_empty() {
                let (size, tail) = rest.split_at_checked(4).ok_or_else(refused)?;
                let n = u32::from_be_bytes(size.try_into().map_err(|_| refused())?) as usize;
                need(n > 0 && n <= MAX_HTTP && out.refs.len() < COUNT)?;
                let (item, next) = tail.split_at_checked(n).ok_or_else(refused)?;
                if let Some(req) = request.take() {
                    out.append(req, item.to_vec())?;
                } else {
                    need(n <= 65536)?;
                    request = Some(item.to_vec());
                }
                rest = next;
            }
        }
        need(request.is_none() && out.refs.len() == COUNT && out.chunks.len() == chunks.len())?;
        for (raw, r) in out.chunks.iter().zip(chunks) {
            need(raw.len() as u64 == r.size_bytes && registry_policy::hash(raw) == r.sha256)?;
        }
        Ok(out)
    }
    fn verify(&self, a: &Anchors, manifest: &[u8]) -> Result<String, LabError> {
        let get = |r: &Reference| {
            let raw = self.objects.get(&r.sha256).ok_or_else(refused)?;
            need(raw.len() as u64 == r.size_bytes)?;
            Ok(raw.clone())
        };
        prefix::completed_prefix(&get, &self.refs, &a.release, &a.terminal, manifest)?;
        let last = self.refs.last().ok_or_else(refused)?;
        let response: HttpResponse = object(&get(&last.response)?)?;
        let date = header(&response, "date")?;
        need(date == SENDER_TAG_DATE)?;
        Ok(date.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn generated_aws() -> Value {
        let image = json!({"imageManifest":std::str::from_utf8(super::super::tests::ORIGINAL_MANIFEST).unwrap(),
            "registryId":"005535963664","repositoryName":"research-lab-alpha-worker","imageManifestMediaType":MEDIA,
            "imageId":{"imageDigest":format!("sha256:{MANIFEST}"),"imageTag":format!("sha256-{MANIFEST}")}});
        Value::Array(
            REQUEST_IDS
                .iter()
                .map(|id| {
                    json!({"images":[image],"failures":[],"ResponseMetadata":{
            "HTTPStatusCode":200,"RetryAttempts":0,"RequestId":id,
            "HTTPHeaders":{"x-amzn-requestid":id,"date":"Tue, 24 Nov 2026 20:19:20 GMT"}}})
                })
                .collect(),
        )
    }

    #[test]
    fn paired_responses_require_original_bytes_and_independent_correlations() {
        let rows = generated_aws();
        let raw = record(&rows).unwrap();
        assert_eq!(
            compare_aws(&raw).unwrap(),
            super::super::tests::ORIGINAL_MANIFEST
        );
        assert!(manifest_from_aws(&raw).is_err()); // generated metadata cannot authenticate AWS
        for (path, replacement) in [
            ("/0/images/0/imageId/imageTag", json!("unselected")),
            ("/1/images/0/imageId/imageDigest", json!("sha256:other")),
            ("/0/images/0/imageManifest", json!("{}")),
            ("/0/images/0/registryId", json!("other")),
            ("/1/images/0/repositoryName", json!("other")),
            ("/0/failures", json!([{"failureCode":"ImageNotFound"}])),
            ("/0/ResponseMetadata/HTTPStatusCode", json!(404)),
            ("/1/ResponseMetadata/RequestId", json!(REQUEST_IDS[0])),
            (
                "/1/ResponseMetadata/HTTPHeaders/x-amzn-requestid",
                json!(REQUEST_IDS[0]),
            ),
            ("/1/ResponseMetadata/RetryAttempts", json!(1)),
        ] {
            let mut invalid = rows.clone();
            *invalid.pointer_mut(path).unwrap() = replacement;
            assert!(compare_aws(&record(&invalid).unwrap()).is_err(), "{path}");
        }
        let mut reordered = rows;
        reordered.as_array_mut().unwrap().reverse();
        assert!(compare_aws(&record(&reordered).unwrap()).is_err());
    }

    #[test]
    #[ignore = "requires the exact attended AWS original mounted read-only"]
    fn exact_attended_tag_and_digest_responses_match_the_original_manifest() {
        let path = std::env::var_os("OLMO_CORRECTED_ECR_ORIGINAL").unwrap();
        let mut raw = std::fs::read(path).unwrap();
        assert_eq!(
            manifest_from_aws(&raw).unwrap(),
            super::super::tests::ORIGINAL_MANIFEST
        );
        raw.push(b' ');
        assert!(manifest_from_aws(&raw).is_err());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "physical private-journal test requires root or the selected Linux service UID"]
    fn physical_capture_reads_all_532_pairs_with_exact_named_terminal() {
        use std::os::unix::fs::{chown, PermissionsExt};
        let uid = unsafe { libc::geteuid() };
        assert!(uid == 0 || uid == UID);
        let directory = tempfile::tempdir().unwrap();
        let dir = File::open(directory.path()).unwrap();
        let write = |name: &str, bytes: &[u8]| {
            let file = directory.path().join(name);
            std::fs::write(&file, bytes).unwrap();
            std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o400)).unwrap();
            if uid != UID { chown(&file, Some(UID), None).unwrap(); }
        };
        let prepared = b"selected fixture preparation";
        let release = b"selected fixture release";
        let mut report = json!({"kind":"report","outcome":"unknown","readback_candidate":false,
            "request_count":COUNT,"profile":Protocol::Ecr.profile()});
        let raw = record(&report).unwrap();
        write("prepared.json", prepared);
        write("accepted.json", release);
        write("report.json", &raw);
        for n in 1..=COUNT {
            write(&format!("{n:04}-request.json"), &record(&json!({"request":n})).unwrap());
            write(&format!("{n:04}-response.json"), &record(&json!({"response":n})).unwrap());
        }
        let named = json!({"name":"report.json","sha256":registry_policy::hash(&raw),"size_bytes":raw.len()});
        report["private_report"] = named.clone();
        let captured = Transcript::capture_dir(&dir, prepared, release, &report).unwrap();
        assert_eq!(captured.refs.len(), COUNT);
        assert_eq!(&captured.objects[&captured.refs[COUNT-1].response.sha256], &record(&json!({"response":COUNT})).unwrap());
        for change in [json!({"name":"accepted.json"}), json!({"size_bytes":0}), json!({"sha256":"wrong"}), json!({"extra":true})] {
            let mut malformed = named.clone();
            malformed.as_object_mut().unwrap().extend(change.as_object().unwrap().clone());
            report["private_report"] = malformed;
            assert!(Transcript::capture_dir(&dir, prepared, release, &report).is_err());
        }
        report["private_report"] = named;
        report["private_report"].as_object_mut().unwrap().remove("name");
        assert!(Transcript::capture_dir(&dir, prepared, release, &report).is_err());
        report["private_report"]["name"] = json!("report.json");
        std::fs::remove_file(directory.path().join("0532-response.json")).unwrap();
        assert!(Transcript::capture_dir(&dir, prepared, release, &report).is_err());
    }

    #[test]
    fn compact_archival_chunks_preserve_all_originals_and_reject_partial_or_changed_data() {
        let mut transcript = Transcript::new();
        for n in 0..COUNT {
            transcript
                .append(n.to_string().into_bytes(), vec![42; 1800])
                .unwrap();
        }
        let dir = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&dir.path().join("archive")).unwrap();
        let mut refs: Vec<_> = transcript
            .chunks
            .iter()
            .map(|b| retain(&archives, b).unwrap())
            .collect();
        let restored = Transcript::replay(&refs, |r| original(&archives, r)).unwrap();
        assert_eq!(restored.chunks, transcript.chunks);
        assert_eq!(
            restored.refs[COUNT - 1].request,
            transcript.refs[COUNT - 1].request
        );
        refs.reverse();
        assert!(Transcript::replay(&refs, |r| original(&archives, r)).is_err());
        refs.reverse();
        assert!(Transcript::replay(&refs[..1], |r| original(&archives, r)).is_err());
        let changed = retain(&archives, &(CHUNK as u32).to_be_bytes()).unwrap();
        refs.push(changed);
        assert!(Transcript::replay(&refs, |r| original(&archives, r)).is_err());
    }
}
