//! Offline collection of the fixed OCI publisher's authenticated HTTP journal.
//! The consumed native release anchors the TLS actor, its final packet anchors
//! the entire request/response chain, and both final GETs supply original bytes.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]
use super::*;
use registry_oci_wire::Protocol;
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde_json::{json, Value};
use std::{
    ffi::CString,
    fs::{File, OpenOptions},
    io::Read,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};

#[path = "admin_registry_oci_stopped.rs"]
mod stopped;
pub use stopped::RetirementAdmission;
pub(super) use stopped::verify_retirement;
#[path = "admin_registry_oci_prefix.rs"]
mod prefix;
#[path = "admin_registry_oci_adopt.rs"]
mod adopt;
pub use adopt::OciReconciliationAdmission;
pub(super) use adopt::verify_reconciliation;

const PROFILE: &str = "administrative_oci_publication_readback_v1";

const HOST: &str = "005535963664.dkr.ecr.us-east-2.amazonaws.com";
const BASE: &str = "/v2/research-lab-alpha-worker/";
const MEDIA: &str = "application/vnd.oci.image.manifest.v1+json";
const MANIFEST: &str = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";
const UID: u32 = 11001;
const MAX_HTTP: usize = 256 * 1024;
const MAX_TOTAL: usize = 24 * 1024 * 1024;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exchange {
    request: Reference,
    response: Reference,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    profile: String,
    native: ar::Observation,
    exchanges: Reference,
    manifest: Reference,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpRequest {
    method: String,
    path: String,
    headers: std::collections::BTreeMap<String, String>,
    body_sha256: String,
    body_bytes: u64,
    authority: String,
    previous_sha256: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpResponse {
    request_sha256: String,
    status: u16,
    headers: Vec<[String; 2]>,
    body_base64: String,
    body_sha256: String,
}
struct Pair {
    request: HttpRequest,
    response: HttpResponse,
    body: Vec<u8>,
}

fn header<'a>(res: &'a HttpResponse, key: &str) -> Result<&'a str, LabError> {
    let mut values = res
        .headers
        .iter()
        .filter(|h| h[0].eq_ignore_ascii_case(key));
    let out = values.next().ok_or_else(refused)?;
    need(values.next().is_none())?;
    Ok(&out[1])
}
fn path(name: &str) -> String {
    format!("{BASE}manifests/{name}")
}
fn check_req(
    p: &Pair,
    method: &str,
    url: &str,
    headers: Value,
    size: u64,
    pin: &str,
) -> Result<(), LabError> {
    need(
        p.request.method == method
            && p.request.path == url
            && serde_json::to_value(&p.request.headers).map_err(storage)? == headers
            && p.request.body_bytes == size
            && p.request.body_sha256 == pin,
    )
}
fn packet(
    get: &impl Fn(&Reference) -> Result<Vec<u8>, LabError>,
    x: &Exchange,
    previous: &str,
) -> Result<Pair, LabError> {
    need(x.request.size_bytes <= 65536 && x.response.size_bytes <= MAX_HTTP as u64)?;
    let req: HttpRequest = object(&get(&x.request)?)?;
    let res: HttpResponse = object(&get(&x.response)?)?;
    need(
        req.authority == HOST
            && req.previous_sha256 == previous
            && req.path.starts_with(BASE)
            && req.path.len() <= 8192
            && res.request_sha256 == x.request.sha256
            && res.headers.len() <= 64
            && (100..=599).contains(&res.status),
    )?;
    lab_core::validate_digest(&req.body_sha256)?;
    let body = B64.decode(&res.body_base64).map_err(|_| refused())?;
    need(
        body.len() <= 65536
            && B64.encode(&body) == res.body_base64
            && registry_policy::hash(&body) == res.body_sha256,
    )?;
    Ok(Pair {
        request: req,
        response: res,
        body,
    })
}
fn next<'a>(set: &mut std::slice::Iter<'a, Pair>) -> Result<&'a Pair, LabError> {
    set.next().ok_or_else(refused)
}
fn upload_location(response: &HttpResponse) -> Result<String, LabError> {
    let raw=header(response,"location")?;
    need(raw.len()<=8192 && raw.bytes().all(|b|b>32&&b<127) && !raw.contains(['#',char::from(92)]))?;
    let loc=raw.strip_prefix(&format!("https://{HOST}:443/"))
        .or_else(||raw.strip_prefix(&format!("https://{HOST}/")))
        .map(|s|format!("/{s}")).unwrap_or_else(||raw.into());
    let (path,query)=loc.split_once('?').unwrap_or((&loc,""));
    let suffix=path.strip_prefix(&format!("{BASE}blobs/uploads/")).ok_or_else(refused)?;
    let basic=|b:u8| b.is_ascii_alphanumeric() || b"._~-".contains(&b);
    need(suffix.split('/').all(|p|!p.is_empty() && p!="." && p!=".." &&
        p.bytes().all(|b|basic(b)||b"+=".contains(&b))))?;
    if !query.is_empty() {
        for field in query.split('&') {
            let (name,opaque)=field.split_once('=').unwrap_or((field,""));
            need(!name.is_empty() && name.bytes().all(basic) &&
                 !["digest","mount","from"].iter().any(|n|name.eq_ignore_ascii_case(n)))?;
            let mut bytes=opaque.bytes();
            while let Some(b)=bytes.next() {
                let decoded=if b==b'%' {
                    let hi=char::from(bytes.next().ok_or_else(refused)?).to_digit(16).ok_or_else(refused)?;
                    let lo=char::from(bytes.next().ok_or_else(refused)?).to_digit(16).ok_or_else(refused)?;
                    (hi*16+lo) as u8
                } else {b};
                need((32..127).contains(&decoded) && !b"&;#%".contains(&decoded) && decoded!=92)?;
            }
        }
    }
    Ok(loc)
}
fn patch_location(protocol: Protocol, pair: &Pair, previous: &str, end: u64) -> Result<String, LabError> {
    let response = &pair.response;
    need(header(response, "range")? == format!("0-{end}"))?;
    let current = upload_location(response)?;
    if response.status == 202 {
        return Ok(current);
    }
    need(protocol == Protocol::Ecr && response.status == 201
        && current == previous && !previous.contains('?')
        && header(response, "location")? == format!("https://{HOST}{previous}")
        && Some(header(response, "docker-upload-uuid")?) == previous.rsplit('/').next()
        && header(response, "content-length")? == "0" && pair.body.is_empty()
        && response.headers.iter().all(|h| !h[0].eq_ignore_ascii_case("docker-content-digest")
                                          && !h[0].eq_ignore_ascii_case("transfer-encoding")))?;
    Ok(current)
}
fn verify_http(
    protocol: Protocol,
    archives: &ArchiveStore,
    refs: &[Exchange],
    release: &Reference,
    final_report: &Value,
) -> Result<Vec<u8>, LabError> {
    verify_originals(protocol, &|r| original(archives, r), refs, release, final_report)
}
fn verify_originals(
    protocol: Protocol,
    get: &impl Fn(&Reference) -> Result<Vec<u8>, LabError>,
    refs: &[Exchange],
    release: &Reference,
    final_report: &Value,
) -> Result<Vec<u8>, LabError> {
    need(final_report["outcome"] == "published_readback" && final_report["readback_candidate"] == true)?;
    let pairs = verified_pairs(protocol, get, refs, release, final_report)?;
    let manifest = &pairs.last().ok_or_else(refused)?.body;
    let mut rows = through_manifest_put(protocol, &pairs, manifest)?;
    let dg = format!("sha256:{MANIFEST}");
    let tag = path(&format!("sha256-{MANIFEST}"));
    let digest_path = path(&dg);
    let accept = json!({"Accept": MEDIA});
    let empty = registry_policy::hash(b"");
    for target in [&tag, &digest_path] {
        let p = next(&mut rows)?;
        check_req(p, "GET", target, accept.clone(), 0, &empty)?;
        need(
            p.response.status == 200
                && header(&p.response, "docker-content-digest")? == dg
                && header(&p.response, "content-type")? == MEDIA
                && p.body == *manifest,
        )?;
    }
    need(rows.next().is_none())?;
    Ok(manifest.clone())
}

fn verified_pairs(
    protocol: Protocol,
    get: &impl Fn(&Reference) -> Result<Vec<u8>, LabError>,
    refs: &[Exchange],
    release: &Reference,
    final_report: &Value,
) -> Result<Vec<Pair>, LabError> {
    need((5..=600).contains(&refs.len()) && final_report["profile"] == protocol.profile()
        && final_report["request_count"] == refs.len() as u64)?;
    let mut bytes = 0u64;
    let mut prev = release.sha256.as_str();
    let mut pairs = Vec::with_capacity(refs.len());
    for x in refs {
        bytes = bytes
            .checked_add(x.request.size_bytes)
            .and_then(|n| n.checked_add(x.response.size_bytes))
            .ok_or_else(refused)?;
        need(bytes <= MAX_TOTAL as u64)?;
        pairs.push(packet(get, x, prev)?);
        prev = &x.response.sha256;
    }
    need(final_report["last_response_or_release_sha256"] == prev)?;
    Ok(pairs)
}

fn through_manifest_put<'a>(
    protocol: Protocol, pairs: &'a [Pair], manifest: &[u8],
) -> Result<std::slice::Iter<'a, Pair>, LabError> {
    let tag = path(&format!("sha256-{MANIFEST}"));
    let dg = format!("sha256:{MANIFEST}");
    let digest_path = path(&dg);
    let empty = registry_policy::hash(b"");
    let accept = json!({"Accept":MEDIA});
    let binary = json!({"Content-Type":"application/octet-stream"});
    need(manifest.len() == 1661 && registry_policy::hash(manifest) == MANIFEST)?;
    let m: Value = lab_core::decode_artifact_record_json_v1(manifest)?;
    let layers = m["layers"].as_array().ok_or_else(refused)?;
    need(m["mediaType"] == MEDIA && layers.len() == 9)?;
    let mut rows = pairs.iter();
    for target in [&tag, &digest_path] {
        let p = next(&mut rows)?;
        check_req(p, "GET", target, accept.clone(), 0, &empty)?;
        let error: Value = serde_json::from_slice(&p.body).map_err(|_| refused())?;
        need(
            p.response.status == 404
                && error["errors"]
                    .as_array()
                    .is_some_and(|e| e.len() == 1 && e[0]["code"] == "MANIFEST_UNKNOWN"),
        )?;
    }
    for blob in std::iter::once(&m["config"]).chain(layers) {
        let dg = blob["digest"].as_str().ok_or_else(refused)?;
        let size = blob["size"].as_u64().ok_or_else(refused)?;
        let head = next(&mut rows)?;
        check_req(
            head,
            "HEAD",
            &format!("{BASE}blobs/{dg}"),
            json!({}),
            0,
            &empty,
        )?;
        if head.response.status == 200 {
            need(
                header(&head.response, "docker-content-digest")? == dg
                    && header(&head.response, "content-length")? == size.to_string(),
            )?;
            continue;
        }
        need(head.response.status == 404)?;
        let post = next(&mut rows)?;
        check_req(
            post,
            "POST",
            &format!("{BASE}blobs/uploads/"),
            json!({}),
            0,
            &empty,
        )?;
        need(post.response.status == 202)?;
        let mut loc = upload_location(&post.response)?;
        for offset in (0..size).step_by(8 * 1024 * 1024) {
            let n = (size - offset).min(8 * 1024 * 1024);
            let end = offset + n - 1;
            let p = next(&mut rows)?;
            if n == size {
                need(dg.strip_prefix("sha256:") == Some(p.request.body_sha256.as_str()))?;
            }
            check_req(
                p,
                "PATCH",
                &loc,
                json!({"Content-Type":"application/octet-stream","Content-Range":format!("{offset}-{end}")}),
                n,
                &p.request.body_sha256,
            )?;
            loc = patch_location(protocol, p, &loc, end)?;
        }
        let sep = if loc.contains('?') { '&' } else { '?' };
        let put = next(&mut rows)?;
        check_req(
            put,
            "PUT",
            &format!("{loc}{sep}digest={dg}"),
            binary.clone(),
            0,
            &empty,
        )?;
        need(put.response.status == 201 && header(&put.response, "docker-content-digest")? == dg)?;
    }
    let put = next(&mut rows)?;
    check_req(
        put,
        "PUT",
        &tag,
        json!({"Content-Type":MEDIA}),
        manifest.len() as u64,
        MANIFEST,
    )?;
    need(put.response.status == 201 && header(&put.response, "docker-content-digest")? == dg)?;
    Ok(rows)
}

#[cfg(target_os = "linux")]
fn open_at(dir: &File, name: &str, directory: bool) -> Result<File, LabError> {
    let n = CString::new(name).map_err(|_| refused())?;
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if directory { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(dir.as_raw_fd(), n.as_ptr(), flags) };
    need(fd >= 0)?;
    let file = unsafe { File::from_raw_fd(fd) };
    let m = file.metadata().map_err(storage)?;
    need(
        m.uid() == UID
            && if directory {
                m.is_dir() && m.mode() & 0o777 == 0o700
            } else {
                m.is_file() && m.nlink() == 1 && m.mode() & 0o777 == 0o400
            },
    )?;
    Ok(file)
}
#[cfg(target_os = "linux")]
fn journal(operation: &str) -> Result<File, LabError> {
    lab_core::validate_digest(operation)?;
    let root = Path::new(super::registry_oci_channel::JOURNALS);
    need(root.canonicalize().map_err(storage)? == root)?;
    let dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(root)
        .map_err(storage)?;
    let m = dir.metadata().map_err(storage)?;
    need(m.uid() == UID && m.mode() & 0o777 == 0o700)?;
    open_at(&dir, operation, true)
}
#[cfg(target_os = "linux")]
fn read(dir: &File, name: &str, maximum: usize) -> Result<Vec<u8>, LabError> {
    let f = open_at(dir, name, false)?;
    let n = f.metadata().map_err(storage)?.len();
    need(n > 0 && n <= maximum as u64)?;
    let mut b = Vec::with_capacity(n as usize);
    f.take(n + 1).read_to_end(&mut b).map_err(storage)?;
    need(b.len() as u64 == n)?;
    Ok(b)
}

/// Existing first observation stays authoritative. A missing or incomplete
/// origin retains its native Unknown; this path cannot consume another start.
pub enum OciCollection {
    AlreadyObserved {
        observation: ar::Observation,
        receipt: crate::Receipt,
    },
    Pending(OciSnapshot),
}
pub struct OciSnapshot {
    protocol: Protocol,
    native: RegistryReport,
    archives: ArchiveStore,
    selected: ar::Instrument,
    start: StartOriginBinding,
    release: Reference,
    final_response: Option<Reference>,
}
fn id(proof: &Reference) -> String {
    format!("registry-oci-published-{}", &proof.sha256[..32])
}
impl Store {
    pub fn capture_oci_publication(
        &self,
        native: RegistryReport,
    ) -> Result<OciCollection, LabError> {
        let runtime = self.administrative_runtime.as_ref().ok_or_else(refused)?;
        runtime.check_store(self)?;
        let obs = &native.observation;
        need(
            native.archive_root == self.private_archives.root()
                && native.generation == self.info()?.generation
                && native.consumed.command_id == obs.consumption_command_id
                && self.receipt(&obs.consumption_command_id)?.as_ref() == Some(&native.consumed),
        )?;
        if let Some((observation, receipt)) = self.registry_original_receipt(&obs.attempt_id)? {
            return Ok(OciCollection::AlreadyObserved {
                observation,
                receipt,
            });
        }
        let reader = SqlReader(&self.connection);
        let raw = original(&self.private_archives, &obs.receipt)?;
        verify_native_observation(obs, &raw, &self.private_archives, &self.artifacts, &reader)?;
        let m: NativeObservation = object(&raw)?;
        need(
            m.consumed_origin == native.consumed_origin
                && m.consumed_receipt == native.consumed
                && m.generation == native.generation,
        )?;
        let origin: Origin = object(&original(&self.private_archives, &m.consumed_origin)?)?;
        let start = origin.start.ok_or_else(refused)?;
        let (_, ex) = ex::execution(&reader, &obs.execution_id)?;
        let selected: ar::Instrument = object(
            &self
                .artifacts
                .read(&ex.instrument_sha256)
                .map_err(storage)?,
        )?;
        let protocol = registry_oci_wire::check_declaration(&selected.purpose.declaration)?;
        let operation: registry_oci_wire::Observation =
            object(&original(&self.private_archives, &m.channel_result)?)?;
        Ok(OciCollection::Pending(OciSnapshot {
            protocol,
            archives: self.private_archives.clone(),
            native,
            selected,
            start,
            release: operation.release,
            final_response: operation.response,
        }))
    }
}

#[cfg(target_os = "linux")]
impl OciSnapshot {
    /// Disk walks and archival copies run outside the Store lock. Every error
    /// leaves the original unresolved evidence available, without another send.
    pub fn verify(self) -> Result<RegistryReport, LabError> {
        let saved = self.collect();
        let mut report = self.native;
        if let Ok(Some(receipt)) = saved {
            report.observation.observation_id = id(&receipt);
            report.observation.outcome = ar::Outcome::Published;
            report.observation.receipt = receipt;
        }
        Ok(report)
    }
    fn collect(&self) -> Result<Option<Reference>, LabError> {
        let Some(final_ref) = self.final_response.as_ref() else {
            return Ok(None);
        };
        let final_value: Value = object(&original(&self.archives, final_ref)?)?;
        if final_value["outcome"] != "published_readback" {
            return Ok(None);
        }
        let prepared = original(&self.archives, &self.start.preparation)?;
        let release = original(&self.archives, &self.release)?;
        need(release == registry_oci_wire::release(&prepared, &self.native.consumed)?)?;
        registry_oci_wire::verify_report(
            &final_value,
            &prepared,
            &release,
            self.selected.maximum_response_bytes,
        )?;
        let dir = journal(&self.start.operation_id)?;
        need(
            read(&dir, "prepared.json", 65536)? == prepared
                && read(&dir, "accepted.json", 65536)? == release,
        )?;
        let mut public = final_value.clone();
        let rf = public
            .as_object_mut()
            .ok_or_else(refused)?
            .remove("private_report")
            .ok_or_else(refused)?;
        let raw = read(&dir, "report.json", 65536)?;
        need(
            raw == record(&public)?
                && rf["sha256"] == registry_policy::hash(&raw)
                && rf["size_bytes"] == raw.len() as u64,
        )?;
        let count = public["request_count"].as_u64().ok_or_else(refused)?;
        need((5..=600).contains(&count))?;
        let mut refs = Vec::new();
        let mut originals = std::collections::BTreeMap::<String, Vec<u8>>::new();
        let mut total = 0usize;
        for n in 1..=count {
            let req = read(&dir, &format!("{n:04}-request.json"), 65536)?;
            let res = read(&dir, &format!("{n:04}-response.json"), MAX_HTTP)?;
            total += req.len() + res.len();
            need(total <= MAX_TOTAL)?;
            let mut pin = |raw: Vec<u8>| {
                let r = Reference {
                    sha256: registry_policy::hash(&raw),
                    size_bytes: raw.len() as u64,
                };
                originals.insert(r.sha256.clone(), raw);
                r
            };
            refs.push(Exchange {
                request: pin(req),
                response: pin(res),
            });
        }
        let get = |r: &Reference| originals.get(&r.sha256).cloned().ok_or_else(refused);
        let manifest = verify_originals(self.protocol, &get, &refs, &self.release, &final_value)?;
        ar::verify_declared_manifest(&manifest, &self.selected.purpose.declaration)?;
        // Archive only after the complete chain matches the final packet from
        // the independently selected process and both original registry reads.
        for raw in originals.values() {
            retain(&self.archives, raw)?;
        }
        let receipt = Proof {
            profile: PROFILE.into(),
            native: self.native.observation.clone(),
            exchanges: retain(&self.archives, &record(&refs)?)?,
            manifest: retain(&self.archives, &manifest)?,
        };
        let raw = record(&receipt)?;
        need(raw.len() as u64 <= self.selected.maximum_response_bytes)?;
        Ok(Some(retain(&self.archives, &raw)?))
    }
}

pub(super) fn finish(
    snapshot: RegistrySnapshot,
    report: RegistryReport,
) -> Result<VerifiedRegistryCommand, LabError> {
    need(
        report.generation == snapshot.generation
            && report.archive_root == snapshot.archive_root
            && report.observation.outcome == ar::Outcome::Published
            && report.observation.read_id.is_none(),
    )?;
    let proof: Proof = object(&original(&snapshot.archives, &report.observation.receipt)?)?;
    let native: NativeObservation = object(&original(&snapshot.archives, &proof.native.receipt)?)?;
    need(
        proof.profile == PROFILE
            && native.generation == report.generation
            && native.consumed_origin == report.consumed_origin
            && native.consumed_receipt == report.consumed,
    )?;
    let manifest = original(&snapshot.archives, &proof.manifest)?;
    snapshot.source.check()?;
    let source = snapshot.source.retain(&snapshot.archives)?;
    snapshot.finish(
        ex::Evidence::AdminRegistry {
            evidence: ar::Evidence::Observe {
                observation: report.observation,
                readback_manifest: Some(manifest),
            },
        },
        source,
        None,
        None,
        None,
        Instant::now() + Duration::from_secs(30),
    )
}

/// Reopen the exact positive publication and original private ECR transcripts.
impl Store {
    pub fn olmo_published_registry_source(
        &self, attempt_id: &str,
    ) -> Result<crate::provisioning::PublishedRegistrySource, LabError> {
        source_from_snapshot(&self.connection, &self.artifacts, &self.private_archives, attempt_id)
    }

    /// Read the committed source from the existing authority before the import
    /// owner has its new credential. The publishing process keeps its writer lock.
    pub fn read_olmo_published_registry_source(
        path: &Path, generation: &str, attempt_id: &str,
    ) -> Result<crate::provisioning::PublishedRegistrySource, LabError> {
        verified_registry_snapshot(path, generation, |conn, artifacts, archives| {
            source_from_snapshot(conn, artifacts, archives, attempt_id)
        })
    }
}

fn verified_registry_snapshot<T>(
    path: &Path, generation: &str,
    read: impl FnOnce(&rusqlite::Connection, &ArtifactStore, &ArchiveStore) -> Result<T, LabError>,
) -> Result<T, LabError> {
    let path = crate::resolved_parent(path)?;
    crate::check_store_paths(&path, false)?;
    crate::check_header(&path)?;
    use rusqlite::{Connection, OpenFlags};
    let conn = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY
        | OpenFlags::SQLITE_OPEN_NO_MUTEX | OpenFlags::SQLITE_OPEN_NOFOLLOW).map_err(storage)?;
    conn.execute_batch("PRAGMA query_only=ON").map_err(storage)?;
    let before = crate::read_info(&conn)?;
    need(before.generation == generation)?;
    let artifacts = ArtifactStore::open(&crate::artifact_path(&path)).map_err(storage)?;
    let private = ArtifactStore::open(&crate::provider_private_path(&path)).map_err(storage)?;
    let archives = ArchiveStore::open(&crate::private_archive_path(&path)).map_err(storage)?;
    crate::verify_connection(&conn, &artifacts, &private, &archives)?;
    // Full verification takes its own read transaction. Bind the projection
    // to the same exact committed history, even with the live writer present.
    conn.execute_batch("BEGIN DEFERRED").map_err(storage)?;
    let after = crate::read_info(&conn)?;
    need(before.head == after.head && before.sequence == after.sequence && before.generation == after.generation)?;
    read(&conn, &artifacts, &archives)
}

fn indexed_observation(conn: &rusqlite::Connection, attempt_id: &str)
    -> Result<(ar::Observation, crate::Receipt), LabError> {
    let key = ar::original_observation_key(attempt_id)?;
    let index = crate::read_entity(conn, &key)?.ok_or_else(refused)?;
    let obs: ar::Observation = serde_json::from_value(index.data).map_err(storage)?;
    need(obs.attempt_id == attempt_id && obs.read_id.is_none()
        && ar::observation(&SqlReader(conn), &obs.observation_id)? == obs)?;
    let command_id: String = conn.query_row(
        "SELECT events.command_id FROM entities JOIN events ON events.sequence=entities.updated_sequence WHERE entities.key=?1",
        [key], |row| row.get(0)).map_err(storage)?;
    let committed = crate::read_receipt(conn, &command_id)?.ok_or_else(refused)?;
    Ok((obs, committed))
}

fn source_from_snapshot(
    conn: &rusqlite::Connection, artifacts: &ArtifactStore, archives: &ArchiveStore, attempt_id: &str,
) -> Result<crate::provisioning::PublishedRegistrySource, LabError> {
        let (obs, committed) = indexed_observation(conn, attempt_id)?;
        if obs.outcome == ar::Outcome::Unknown {
            return adopt::source(conn, artifacts, archives, &obs);
        }
        let proof: Proof = object(&original(archives, &obs.receipt)?)?;
        let manifest = original(archives, &proof.manifest)?;
        verify_retained(&obs, Some(&manifest), archives, artifacts, &SqlReader(conn))?;
        let native: NativeObservation = object(&original(archives, &proof.native.receipt)?)?;
        let origin: Origin = object(&original(archives, &native.consumed_origin)?)?;
        let start = origin.start.ok_or_else(refused)?;
        let prepared = registry_oci_wire::Prepared::parse(&original(archives, &start.preparation)?)?;
        let refs: Vec<Exchange> = object(&original(archives, &proof.exchanges)?)?;
        let response: HttpResponse = object(&original(archives, &refs.last().ok_or_else(refused)?.response)?)?;
        Ok(crate::provisioning::PublishedRegistrySource {
            observation_id: obs.observation_id,
            publication_receipt_sha256: obs.receipt.sha256,
            committed_sequence: committed.sequence,
            manifest_sha256: proof.manifest.sha256,
            push_credential_sha256: prepared.prepare.credential_sha256,
            final_http_date: header(&response, "date")?.into(),
        })
}

/// Replay from retained Rust archives only. The SQLite snapshot supplies the
/// original operating activation and paid enrollment to native verification.
pub(super) fn verify_retained(
    o: &ar::Observation,
    manifest: Option<&[u8]>,
    archives: &ArchiveStore,
    artifacts: &ArtifactStore,
    reader: &impl StateReader,
) -> Result<(), LabError> {
    lab_core::validate_digest(&o.receipt.sha256)?;
    need(
        o.outcome == ar::Outcome::Published
            && o.read_id.is_none()
            && o.observation_id == id(&o.receipt),
    )?;
    let proof: Proof = object(&original(archives, &o.receipt)?)?;
    let n = &proof.native;
    need(
        proof.profile == PROFILE
            && n.outcome == ar::Outcome::Unknown
            && n.read_id.is_none()
            && n.attempt_id == o.attempt_id
            && n.execution_id == o.execution_id
            && n.worker_id == o.worker_id
            && n.consumption_command_id == o.consumption_command_id
            && n.request_sha256 == o.request_sha256
            && n.enrollment_id == o.enrollment_id,
    )?;
    let raw = original(archives, &n.receipt)?;
    verify_native_observation(n, &raw, archives, artifacts, reader)?;
    let native: NativeObservation = object(&raw)?;
    let channel: registry_oci_wire::Observation =
        object(&original(archives, &native.channel_result)?)?;
    let final_value: Value = object(&original(
        archives,
        channel.response.as_ref().ok_or_else(refused)?,
    )?)?;
    let refs: Vec<Exchange> = object(&original(archives, &proof.exchanges)?)?;
    let (_, execution) = ex::execution(reader, &o.execution_id)?;
    let selected: ar::Instrument = object(
        &artifacts
            .read(&execution.instrument_sha256)
            .map_err(storage)?,
    )?;
    let protocol = registry_oci_wire::check_declaration(&selected.purpose.declaration)?;
    let checked = verify_http(protocol, archives, &refs, &channel.release, &final_value)?;
    need(original(archives, &proof.manifest)? == checked && manifest == Some(checked.as_slice()))?;
    ar::verify_declared_manifest(&checked, &selected.purpose.declaration)
}

#[cfg(test)]
mod tests {
    use super::*;
    pub(super) const ORIGINAL_MANIFEST:&[u8]=br#"{"config":{"digest":"sha256:4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7","mediaType":"application/vnd.oci.image.config.v1+json","size":9816},"layers":[{"digest":"sha256:7fd1ebe418b5079d4aa36f416af9b143d127bc75b0155d71cb5fd559b5e04d39","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":28249323},{"digest":"sha256:6e0ba8ba048777f5354b5a7cb497ae5261116fac8246160c06fc045c8300c582","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":3342298},{"digest":"sha256:86a9e13e035d8e44ae37bfebc52c7fc68898fde19b4b26dd0585f2231fcfaf2c","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":15966608},{"digest":"sha256:f9d2fb07d6f062d06ddc7aa58191cc5359c728f54af6cebe69a37d2c89e72a0d","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":249},{"digest":"sha256:468066e9778efb0fc4742c2ac219e743592b5349f1bd4725ee2aa960bf1cbd4f","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":4198975973},{"digest":"sha256:89c63682e47de0a72ca5b52a0cda05fece984e6a58dbd772ecaf81a1aff62602","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":1174},{"digest":"sha256:947c9ff83c3f6dff413d26aeb8715eed0aa3f9442ee2e29bcc12991cf0200069","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":552177},{"digest":"sha256:088ef4e5769ef0ae6c416c32bab4a6ac2b066bed75b7057e9b1aafb36904b4cc","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":7473},{"digest":"sha256:093aeef665140bd54633d5827f34ddb0fe3d582561ee914bbebd88038bb93a4e","mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","size":2414}],"mediaType":"application/vnd.oci.image.manifest.v1+json","schemaVersion":2}"#;

    #[test]
    fn read_only_export_requires_a_committed_publication_while_writer_stays_open() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("case.sqlite3");
        let writer = Store::create(&db, "generated-qualification").unwrap();
        let before = writer.info().unwrap();
        let err = Store::read_olmo_published_registry_source(&db, &before.generation, "unpublished");
        assert!(matches!(err, Err(LabError::Invalid(_)) | Err(LabError::Conflict(_))));
        assert_eq!(writer.info().unwrap().head, before.head);
        assert_eq!(writer.info().unwrap().sequence, before.sequence);
        assert!(Store::open(&db, &before.generation).is_err());
    }

    #[test]
    fn rotating_location_retains_same_repository_scope() {
        let response=|url:String| HttpResponse{request_sha256:String::new(),status:202,
            headers:vec![["Location".into(),url]],body_base64:String::new(),body_sha256:String::new()};
        let base=format!("{BASE}blobs/uploads/");
        let safe=format!("{base}changed.123/part_2?Ticket=cache%2Btoken%3D&phase");
        assert_eq!(upload_location(&response(format!("https://{HOST}:443{safe}"))).unwrap(),safe);
        for invalid in [format!("https://evil.example{safe}"),format!("https://{HOST}:9443{safe}"),
            format!("{base}a/%2e%2e/stuff"),format!("{base}a/../stuff"),format!("{base}a?%64igest=value"),
            format!("{base}a?t=x%26digest=value"),format!("{base}a?mOuNt=value"),format!("{base}a?x=%0d")] {
            assert!(upload_location(&response(invalid)).is_err());
        }
    }

    fn fixture(archives: &ArchiveStore, upload_config: bool) -> (Reference, Vec<Exchange>, Value) {
        let release = retain(archives, b"private test release").unwrap();
        let raw = ORIGINAL_MANIFEST;
        assert_eq!(registry_policy::hash(raw), MANIFEST);
        let m: Value = serde_json::from_slice(raw).unwrap();
        let dg = format!("sha256:{MANIFEST}");
        let tag = path(&format!("sha256-{MANIFEST}"));
        let addr = path(&dg);
        let accept = json!({"Accept":MEDIA});
        let mut prev = release.sha256.clone();
        let mut refs = vec![];
        let mut append = |method: &str,
                          url: &str,
                          headers: Value,
                          body: &[u8],
                          status: u16,
                          fields: Value,
                          reply: &[u8]| {
            // The journal records a digest and byte count for outgoing data, not the body.
            let (hash, count) = if method == "PATCH" {
                (m["config"]["digest"].as_str().unwrap()[7..].to_owned(), 9816)
            } else {
                (registry_policy::hash(body), body.len())
            };
            let req = json!({"method":method,"path":url,"headers":headers,"body_sha256":hash,
                "body_bytes":count,"authority":HOST,"previous_sha256":prev});
            let request = retain(archives, &record(&req).unwrap()).unwrap();
            let res = json!({"request_sha256":request.sha256,"status":status,"headers":fields,
                "body_base64":B64.encode(reply),"body_sha256":registry_policy::hash(reply)});
            let response = retain(archives, &record(&res).unwrap()).unwrap();
            prev = response.sha256.clone();
            refs.push(Exchange { request, response });
        };
        for target in [&tag, &addr] {
            append(
                "GET",
                target,
                accept.clone(),
                b"",
                404,
                json!([]),
                br#"{"errors":[{"code":"MANIFEST_UNKNOWN"}]}"#,
            );
        }
        for b in std::iter::once(&m["config"]).chain(m["layers"].as_array().unwrap()) {
            let dg = b["digest"].as_str().unwrap();
            let sz = b["size"].as_u64().unwrap();
            if upload_config && b == &m["config"] {
                let session = format!("{BASE}blobs/uploads/generated-session");
                append("HEAD", &format!("{BASE}blobs/{dg}"), json!({}), b"", 404, json!([]), b"");
                append("POST", &format!("{BASE}blobs/uploads/"), json!({}), b"", 202,
                       json!([["Location",&session]]), b"");
                append("PATCH", &session, json!({"Content-Type":"application/octet-stream",
                    "Content-Range":"0-9815"}), b"", 201,
                    json!([["Location",format!("https://{HOST}{session}")],["Range","0-9815"],
                           ["Content-Length","0"],["Docker-Upload-UUID","generated-session"]]), b"");
                append("PUT", &format!("{session}?digest={dg}"), json!({"Content-Type":"application/octet-stream"}),
                       b"", 201, json!([["Docker-Content-Digest",dg]]), b"");
                continue;
            }
            append(
                "HEAD",
                &format!("{BASE}blobs/{dg}"),
                json!({}),
                b"",
                200,
                json!([
                    ["Docker-Content-Digest", dg],
                    ["Content-Length", sz.to_string()]
                ]),
                b"",
            );
        }
        append(
            "PUT",
            &tag,
            json!({"Content-Type":MEDIA}),
            raw,
            201,
            json!([["Docker-Content-Digest", dg]]),
            b"",
        );
        for target in [&tag, &addr] {
            append(
                "GET",
                target,
                accept.clone(),
                b"",
                200,
                json!([["Docker-Content-Digest", dg], ["Content-Type", MEDIA]]),
                raw,
            );
        }
        let report = json!({"profile":Protocol::Legacy.profile(),"outcome":"published_readback","readback_candidate":true,"request_count":refs.len(),
                           "last_response_or_release_sha256":prev});
        (release, refs, report)
    }

    #[test]
    fn oci_collection_confirms_exact_original_tag_digest_and_manifest() {
        let root = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&root.path().join("private")).unwrap();
        let (release, refs, report) = fixture(&archives, false);
        assert_eq!(
            verify_http(Protocol::Legacy, &archives, &refs, &release, &report).unwrap(),
            ORIGINAL_MANIFEST
        );
        let wrong = retain(&archives, b"other consumed release").unwrap();
        assert!(verify_http(Protocol::Legacy, &archives, &refs, &wrong, &report).is_err());
        assert!(verify_http(Protocol::Legacy, &archives, &refs[..refs.len() - 1], &release, &report).is_err());
        let mut swapped = refs.clone();
        swapped.swap(1, 2);
        assert!(verify_http(Protocol::Legacy, &archives, &swapped, &release, &report).is_err());
        let mut uncertain = report.clone();
        uncertain["outcome"] = json!("unknown");
        assert!(verify_http(Protocol::Legacy, &archives, &refs, &release, &uncertain).is_err());
    }
    #[test]
    fn oci_collection_accepts_ecr_session_ack_only_under_its_selected_sender() {
        let root = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&root.path().join("private")).unwrap();
        let (release, refs, mut report) = fixture(&archives, true);
        let sender = "e09fcd557d7c73d54240187f911c671a162d575bae46e49b6568647719c9bdff";
        report["profile"] = json!("olmo-oci-registry-publication/2");
        let protocol = Protocol::from_sender(sender).unwrap();
        assert_eq!(report["profile"], protocol.profile());
        assert_eq!(verify_http(protocol, &archives, &refs, &release, &report).unwrap(), ORIGINAL_MANIFEST);
        assert!(verify_http(Protocol::Legacy, &archives, &refs, &release, &report).is_err());
        report["profile"] = json!("olmo-oci-registry-publication/1");
        assert!(verify_http(protocol, &archives, &refs, &release, &report).is_err());
        assert!(verify_http(Protocol::Legacy, &archives, &refs, &release, &report).is_err());

        let mut pair = packet(&|r| original(&archives, r), &refs[4], &refs[3].response.sha256).unwrap();
        let previous = pair.request.path.clone();
        assert!(patch_location(protocol, &pair, &previous, 9814).is_err());
        assert!(patch_location(protocol, &pair, &format!("{previous}/changed"), 9815).is_err());
        pair.body.push(1);
        assert!(patch_location(protocol, &pair, &previous, 9815).is_err());
        pair.body.clear();
        for entry in [["Docker-Content-Digest", MANIFEST], ["Transfer-Encoding", "chunked"],
                      ["Docker-Upload-UUID","generated-session"], ["Content-Length","0"]] {
            pair.response.headers.push(entry.map(str::to_owned));
            assert!(patch_location(protocol, &pair, &previous, 9815).is_err());
            pair.response.headers.pop();
        }
        for header in ["docker-upload-uuid","range","content-length","location"] {
            let index = pair.response.headers.iter().position(|f|f[0].eq_ignore_ascii_case(header)).unwrap();
            let original = std::mem::replace(&mut pair.response.headers[index][1], "unrelated".to_owned());
            assert!(patch_location(protocol, &pair, &previous, 9815).is_err());
            pair.response.headers[index][1] = original;
        }
    }

    #[test]
    fn oci_collection_rejects_same_chain_final_body_substitution() {
        let root = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&root.path().join("private")).unwrap();
        let (release, mut refs, mut report) = fixture(&archives, false);
        let last = refs.last_mut().unwrap();
        let mut original_reply: HttpResponse =
            object(&original(&archives, &last.response).unwrap()).unwrap();
        original_reply.body_base64 = B64.encode(b"not the selected immutable manifest");
        original_reply.body_sha256 = registry_policy::hash(b"not the selected immutable manifest");
        last.response = retain(&archives, &record(&original_reply).unwrap()).unwrap();
        report["last_response_or_release_sha256"] = json!(last.response.sha256);
        assert!(verify_http(Protocol::Legacy, &archives, &refs, &release, &report).is_err());
    }
}

#[cfg(test)]
mod qualification {
    use super::*;
    #[test]
    #[ignore = "requires the network-isolated Python worker's original TLS journal"]
    fn oci_collection_reopens_actual_linux_worker_fixture() {
        let path = std::env::var_os("OLMO_TLS_FIXTURE_ORIGINALS").unwrap();
        let fixture: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
        assert_eq!(fixture["scope"], "local_tls_fixture");
        assert_eq!(fixture["cloud_calls"], 0);
        let files = &fixture["fixture_originals"];
        let raw = |name: &str| B64.decode(files[name].as_str().unwrap()).unwrap();
        let root = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&root.path().join("originals")).unwrap();
        let release = retain(&archives, &raw("accepted.json")).unwrap();
        let report: Value = object(&raw("report.json")).unwrap();
        let count = report["request_count"].as_u64().unwrap();
        let protocol = if report["profile"] == Protocol::Ecr.profile() {
            let source = fixture["sender_sha256"].as_str().unwrap();
            let selected = Protocol::from_sender(source).unwrap();
            assert_eq!(selected, Protocol::Ecr);
            assert_eq!(fixture["patch_bytes"], 4_247_097_689_u64 + 9816);
            assert_eq!(fixture["finalized_blobs"], 10);
            // Two preflight GETs, three operations per blob besides PATCH, one
            // manifest PUT and the immutable tag and digest readbacks.
            assert_eq!(count, fixture["patch_201_count"].as_u64().unwrap() + 35);
            selected
        } else {
            assert_eq!(count, 18);
            Protocol::Legacy
        };
        let mut refs = vec![];
        for i in 1..=count {
            refs.push(Exchange {
                request: retain(&archives, &raw(&format!("{i:04}-request.json"))).unwrap(),
                response: retain(&archives, &raw(&format!("{i:04}-response.json"))).unwrap(),
            });
        }
        let manifest = verify_http(protocol, &archives, &refs, &release, &report).unwrap();
        assert_eq!(registry_policy::hash(&manifest), MANIFEST);
    }
}
