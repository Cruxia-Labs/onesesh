//! Original-source custody for the one reviewed, two-release image. The caller supplies
//! a mixed sender's frozen bytes and a separately selected daemon UID. This function
//! only reads archived objects. It cannot observe a socket, mint a proof or mark a run.
use super::*;

const PROFILE: &str = "fixed_mixed_tiny_source_archive_v1";
const PARENT: &str = "d4c6b1a155e5e82c337ea7a1151d101f5369cc3d710059a2365a26cf13b6ada9";
const LAYER: &str = "901ee0bd4c9787ef1376925fe092f2ff663e8763e0dcfdd6020e8eb07fca325a";

// These retain the actual bounded inputs to the source-layer verification, alongside
// its output. A digest of an investigator-authored finding cannot replace originals.
const ORIGINALS: &[(&str, &str, u64)] = &[
    ("parent_manifest", PARENT, 65536),
    (
        "parent_config",
        "a9f6d1fb9e270530e644450059c95da74157ebfb014a88da763c3b6627866d96",
        65536,
    ),
    ("source_layer", LAYER, 131072),
    (
        "source_context",
        "93364ffb15f43accc8383e3ff266d04e407b698bab23b898910221a126eeed69",
        524288,
    ),
    (
        "source_checker",
        "646dacc176dc25204f2c84489dc5e4158df707a2ac6b61c3a272b80a14477128",
        16384,
    ),
    (
        "source_transcript",
        "616c018af453b12618843b3bfbf8cf91408682ed9a61fca6439dfb8d0508dca4",
        2048,
    ),
    (
        "supervisor_v1",
        "7379209957e45b726fdd56464cc603f305e776b7c10841d4d7c73da37487fdaf",
        131072,
    ),
    (
        "supervisor_v2",
        "0d9062770f8edf3f5ce4a5392bbfcea4ce8349af87c5c6ea29a958ef42542277",
        131072,
    ),
    (
        "launcher",
        "4b0065aad861515c097b41fea6464fad8e9a0834fd8f83ad117d8aaf950559f5",
        2048,
    ),
];

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema_version: u32,
    profile: String,
    objects: BTreeMap<String, core::PrivateRef>,
}

enum Source<'a> { Archive(&'a ArchiveStore), Memory(&'a BTreeMap<String,Vec<u8>>) }
struct Objects<'a> {
    source: Source<'a>,
    refs: &'a BTreeMap<String, core::PrivateRef>,
    used: BTreeSet<String>,
}

impl Objects<'_> {
    fn take(&mut self, name: &str, digest: &str, maximum: u64) -> Result<Vec<u8>, LabError> {
        let reference = self
            .refs
            .get(name)
            .ok_or_else(|| invalid("mixed original missing"))?;
        need(
            self.used.insert(name.to_owned())
                && reference.sha256 == digest
                && (1..=maximum).contains(&reference.size_bytes),
            "mixed original identity, size or selection differs",
        )?;
        match &self.source {
            Source::Archive(archives)=>retained(archives,self.refs,name),
            Source::Memory(values)=>{
                let bytes=values.get(&reference.sha256).ok_or_else(||invalid("mixed original missing"))?;
                need(bytes.len() as u64==reference.size_bytes && hash(bytes)==reference.sha256,"mixed original bytes differ")?;
                Ok(bytes.clone())
            }
        }
    }
}

/// Audit the frozen mixed Tiny sender, its two numerical releases and their image.
///
/// `sender_bytes` is the schema-3 sender configuration. `selection_bytes` is the
/// canonical record selected by its `target_evidence_sha256`, with version 1,
/// profile `fixed_mixed_tiny_source_archive_v1` and an `objects` map of named
/// private archive references. The caller selects the expected daemon UID.
///
/// Success verifies custody of the original source-layer check and its inputs.
/// It neither reruns the checker nor attests to an installed socket, service or
/// available resources. The result is not an activation or start proof.
pub fn verify_archived_mixed_tiny_sources(
    archives: &ArchiveStore,
    sender_bytes: &[u8],
    selection_bytes: &[u8],
    daemon_uid: u32,
) -> Result<(), LabError> {
    verify_sources(Source::Archive(archives),sender_bytes,selection_bytes,daemon_uid)
}
/// Bounded source verification before any publication; no authority or custody token.
pub(crate) fn verify_memory_sources(values:&BTreeMap<String,Vec<u8>>,sender_bytes:&[u8],selection_bytes:&[u8],daemon_uid:u32)->Result<(),LabError>{
    let selection:Selection=parse(selection_bytes)?;
    let keys:BTreeSet<_>=selection.objects.values().map(|r|r.sha256.clone()).collect();
    need(keys==values.keys().cloned().collect(),"mixed memory inventory differs")?;
    verify_sources(Source::Memory(values),sender_bytes,selection_bytes,daemon_uid)
}
fn verify_sources(source:Source<'_>,sender_bytes:&[u8],selection_bytes:&[u8],daemon_uid:u32)->Result<(),LabError>{
    need(
        sender_bytes.len() <= 128 * 1024 && selection_bytes.len() <= 16 * 1024,
        "mixed archive controls exceed bounds",
    )?;
    let sender = tiny_release::MixedSenderConfig::parse(sender_bytes)?;
    let selection: Selection = parse(selection_bytes)?;
    need(
        hash(selection_bytes) == sender.target_evidence_sha256
            && record(&selection)? == selection_bytes
            && selection.schema_version == 1
            && selection.profile == PROFILE
            && (1..u32::MAX).contains(&daemon_uid),
        "mixed archive selection differs",
    )?;
    let mut objects = Objects {
        source,
        refs: &selection.objects,
        used: BTreeSet::new(),
    };
    let train = &sender.training_release;
    let draw = &sender.draw_release;
    need(
        train.executable == draw.executable
            && train.interpreter_sha256 == draw.interpreter_sha256
            && train
                .source_sha256
                .iter()
                .all(|(name, value)| draw.source_sha256.get(name) == Some(value)),
        "mixed numerical releases disagree on shared files",
    )?;
    for (name, digest) in &draw.source_sha256 {
        objects.take(&format!("source:{name}"), digest, 128 * 1024)?;
    }
    objects.take("interpreter", &train.interpreter_sha256, 64 * 1024 * 1024)?;
    for &(name, digest, max) in ORIGINALS {
        objects.take(name, digest, max)?;
    }
    // Select the canonical supervisor bytes before reading the archive. A
    // caller-supplied digest must not select arbitrary data from custody.
    let supervisor = record(&json!({
        "schema_version":2,"profile":if sender.profile == tiny_release::POLICY_SENDER_PROFILE {
            "fixed_policy_tiny_host_supervisor_v1"
        } else { "fixed_mixed_tiny_host_supervisor_v2" },
        "peer_uid":daemon_uid,"image_id":sender.image_id,
        "training_release_sha256":train.release_sha256,"draw_release_sha256":draw.release_sha256,
        "docker_client_sha256":"adbc67ecdc2cd2d350c01a5964a205bd81470b485aba1fb90c2f559de9e4584f"
    }))?;
    need(
        hash(&supervisor) == sender.supervisor_sha256,
        "mixed supervisor role, identity or engine differs",
    )?;
    objects.take(
        "supervisor_config",
        &sender.supervisor_sha256,
        supervisor.len() as u64,
    )?;
    let image_digest = sender
        .image_id
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("mixed image digest"))?;
    let manifest = lab_core::decode_record_json(&objects.take("manifest", image_digest, 65536)?)?;
    if sender.profile == tiny_release::POLICY_SENDER_PROFILE {
        let overlay = "42be9de569d6de6a8d7983b1cd42e0f7156a0fe01b8a840bc5d2f91571a15cdc";
        let layer = manifest["layers"].as_array().and_then(|layers| layers.last())
            .ok_or_else(|| invalid("successor image overlay absent"))?;
        need(layer["digest"] == format!("sha256:{overlay}") && layer["size"] == 5507,
            "successor image overlay descriptor differs")?;
        need(objects.take("policy_bridge_overlay", overlay, 5507)?.len() == 5507,
            "successor image overlay size differs")?;
    }
    let config_digest = manifest["config"]["digest"]
        .as_str()
        .and_then(|s| s.strip_prefix("sha256:"))
        .ok_or_else(|| invalid("mixed image config digest"))?;
    let config_bytes = objects.take("image_config", config_digest, 65536)?;
    need(
        manifest["config"]["size"].as_u64() == Some(config_bytes.len() as u64),
        "mixed image configuration size differs",
    )?;
    need(
        objects.used.len() == objects.refs.len(),
        "unselected mixed archive object",
    )
}

#[cfg(test)]
#[path = "activation_fixed_mixed_archive_tests.rs"]
mod tests;

/// Disposable qualification helper only. It reuses the actual bounded corpus
/// loader and unchanged production audit; no test-only custody token exists.
#[cfg(test)]
pub(crate) fn retained_fixture_corpus(store:&ArchiveStore,episode:&Path,source:&Path,work_root:&Path)->Result<(Vec<u8>,Vec<u8>),LabError>{
    let (mut sender,selection)=tests::build(store,episode,source);
    let raw=record(&selection)?;
    sender["target_evidence_sha256"]=json!(hash(&raw));
    sender["work_root"]=json!(work_root);
    let sender=record(&sender)?;
    verify_archived_mixed_tiny_sources(store,&sender,&raw,11001)?;
    Ok((sender,raw))
}
