//! Production custody and replay for the fixed Tiny capability. Provider
//! policies remain unavailable until their rate-origin verifier qualifies.
use super::*;
use crate::retired_source_checker::ClientEnrollment;
use crate::{activation_provenance as provenance, activation_targets as targets, tiny_release};
use crate::{activation_replacement_targets as replacement_targets, replacement_store_anchor::StoreAnchor};
#[path = "activation_fixed_host.rs"]
mod fixed_host;
#[path = "activation_olmo.rs"]
mod olmo;
#[path = "activation_provider.rs"]
mod provider;
// Archive inspection only. Selection and acquisition remain separate.
#[path = "activation_fixed_mixed_archive.rs"]
pub(super) mod fixed_mixed_archive;
#[path = "activation_staged_mixed.rs"]
pub(super) mod staged_mixed;
pub(super) use staged_mixed::selected_document as uses_staged_mixed_target;
#[cfg(test)]
#[path = "activation_production_tests.rs"]
mod tests;
#[cfg(test)]
#[path = "activation_replacement_proof_tests.rs"]
mod replacement_proof_tests;

fn control_pins(config: &Config, selected: &BTreeMap<String, Vec<u8>>) -> Result<(), LabError> {
    let base = [
        ("document", &config.document),
        ("enrollment", &config.enrollment),
        ("retirement_plan", &config.retirement_plan),
        ("retirement_receipt", &config.retirement_receipt),
        ("retirement_completion", &config.retirement_completion),
    ];
    let names: BTreeSet<_> = base.iter().map(|(n, _)| *n).collect();
    let extra: BTreeSet<_> = provenance::REQUIRED_EVIDENCE
        .iter()
        .filter(|s| s.capture_path.is_none() && !names.contains(s.name))
        .map(|s| s.name.to_owned())
        .collect();
    need(
        config
            .production_provenance
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
            == extra,
        "retained production provenance selection differs",
    )?;
    for (name, pin) in base.into_iter().chain(
        config
            .production_provenance
            .iter()
            .map(|(n, p)| (n.as_str(), p)),
    ) {
        need(
            selected.get(name).is_some_and(|b| hash(b) == pin.sha256),
            "retained production control pin differs",
        )?;
    }
    need(
        config.target_layout.as_ref().is_some_and(|p| {
            selected
                .get("target_layout")
                .is_some_and(|b| hash(b) == p.sha256)
        }),
        "retained target layout pin differs",
    )
}

fn controls(v: &FixedOperationalVerifier) -> Result<BTreeMap<String, Vec<u8>>, LabError> {
    let mut out = v.controls()?;
    let expected: BTreeSet<_> = provenance::REQUIRED_EVIDENCE
        .iter()
        .filter(|s| s.capture_path.is_none() && !out.contains_key(s.name))
        .map(|s| s.name.to_owned())
        .collect();
    need(
        v.config
            .production_provenance
            .keys()
            .cloned()
            .collect::<BTreeSet<_>>()
            == expected,
        "production provenance selection incomplete or unexpected",
    )?;
    for s in provenance::REQUIRED_EVIDENCE {
        if let Some(existing) = out.get(s.name) {
            need(
                existing.len() <= s.maximum_bytes,
                "production control exceeds bound",
            )?;
            continue;
        }
        let bytes = match s.capture_path {
            Some(relative) => {
                regular(&v.config.capture_root.join(relative), s.maximum_bytes, true)?
            }
            None => pinned(&v.config.production_provenance[s.name], s.maximum_bytes)?,
        };
        out.insert(s.name.into(), bytes);
    }
    let layout = v
        .config
        .target_layout
        .as_ref()
        .ok_or_else(|| invalid("production target layout missing"))?;
    out.insert("target_layout".into(), pinned(layout, MAX_CONTROL)?);
    control_pins(&v.config, &out)?;
    Ok(out)
}
fn retained(
    a: &ArchiveStore,
    refs: &BTreeMap<String, core::PrivateRef>,
    name: &str,
) -> Result<Vec<u8>, LabError> {
    let r = refs
        .get(name)
        .ok_or_else(|| invalid("production retained input missing"))?;
    let b = a.read(&r.sha256).map_err(storage)?;
    need(
        b.len() as u64 == r.size_bytes,
        "production retained input size differs",
    )?;
    Ok(b)
}
fn put(
    a: &ArchiveStore,
    refs: &mut BTreeMap<String, core::PrivateRef>,
    name: &str,
    body: &[u8],
) -> Result<(), LabError> {
    need(!refs.contains_key(name), "duplicate production proof name")?;
    let r = a.put(body).map_err(storage)?;
    refs.insert(
        name.into(),
        core::PrivateRef {
            sha256: r.sha256,
            size_bytes: r.bytes,
        },
    );
    Ok(())
}
/// Separate target custody from the route-specific financial issuer.
fn composite_targets(doc: &core::ActivationDocument) -> bool {
    core::is_composite(doc) || core::is_kimi_session_composite(doc)
}
fn production_shape(doc: &core::ActivationDocument) -> Result<(), LabError> {
    core::validate_document(doc)?;
    need(
        doc.provenance_profile == LINUX,
        "production activation requires Linux provenance",
    )?;
    if composite_targets(doc) {return Ok(());}
    match doc.capabilities.as_slice() {
        [core::Capability::Olmo { .. }] if doc.profile == core::OLMO_PROFILE => Ok(()),
        [core::Capability::Tiny { evaluation_release_sha256: None, .. }] => Ok(()),
        [core::Capability::Provider { route,model,continuation_format,.. }]
            if route=="anthropic_direct"&&model=="claude-fable-5-1"&&continuation_format=="anthropic_messages_v1" => Ok(()),
        [core::Capability::Tiny { evaluation_release_sha256: Some(_), .. }] if staged_mixed::selected_document(doc) => Ok(()),
        [core::Capability::Tiny { .. }] => Err(invalid(
            "paired Tiny activation requires a qualified mixed worker target and current host resource proof",
        )),
        _ => Err(invalid("unsupported production capability set; one qualified Tiny or direct Fable target required")),
    }
}
fn validate_targets(doc:&core::ActivationDocument,enrollment:&Enrollment)->Result<(),LabError>{
 need(enrollment.targets.len()==doc.capabilities.len(),"production target count differs")?;
 let mut ids=BTreeSet::new();
 for target in &enrollment.targets {
  need(ids.insert(&target.capability_id),"duplicate production target")?;
  let cap=doc.capabilities.iter().find(|c|c.id()==target.capability_id).ok_or_else(||invalid("unknown target capability"))?;
  need(target_sha256(target)?==cap.target(),"target capability hash differs")?;
 }
 Ok(())
}
fn target_role(doc:&core::ActivationDocument,base:&str,id:&str)->String{
 if composite_targets(doc){format!("{base}:{id}")}else{base.into()}
}
// Every writable member is checked against every actually loaded source,
// credential and control exclusion. Target paths are checked separately so a
// real source directory equal to the other target is never filtered away.
fn composite_cross_targets(doc:&core::ActivationDocument,enrollment:&Enrollment,layout:&targets::Layout,alias:&DirectoryIdentity,proofs:&[(String,Vec<PathBuf>,Vec<u8>)])->Result<(),LabError>{
 if !composite_targets(doc){return Ok(());}
 validate_targets(doc,enrollment)?;
 need(proofs.len()==2,"composite target proof count differs")?;
 let mut ids=BTreeSet::new();let mut protected=BTreeSet::new();
 for(id,paths,_)in proofs {need(ids.insert(id),"duplicate composite target proof")?;protected.extend(paths.iter().cloned());}
 let protected:Vec<_>=protected.into_iter().collect();
 let a=layout.compare_path(&enrollment.targets[0].work_root.path)?;
 let b=layout.compare_path(&enrollment.targets[1].work_root.path)?;
 need(!a.starts_with(&b)&&!b.starts_with(&a),"composite writable targets overlap")?;
 for target in &enrollment.targets {
  let(_,_,mounts)=proofs.iter().find(|(id,_,_)|id==&target.capability_id).ok_or_else(||invalid("composite target proof missing"))?;
  if provider::selected_for(doc,&target.capability_id){targets::qualify_provider_workspace(layout,alias,target,&target.work_root,&protected,mounts)?;}
  else{targets::qualify(layout,alias,target,&target.work_root,&protected,mounts)?;}
 }
 Ok(())
}
fn cross_choices(doc:&core::ActivationDocument,enrollment:&Enrollment,choices:&[(&str,Selected)])->Result<(),LabError>{
 if !composite_targets(doc){return Ok(());}
 let layout:targets::Layout=parse(&choices[0].1.controls["target_layout"])?;
 let proofs=choices.iter().map(|(id,c)|(id.to_string(),c.protected.clone(),c.mounts.clone())).collect::<Vec<_>>();
 composite_cross_targets(doc,enrollment,&layout,&observed_alias(&layout)?,&proofs)
}
fn target_paths(
    c: &BTreeMap<String, Vec<u8>>,
    target: &TargetEnrollment,
    adapter_paths: &[PathBuf],
    config: &Config,
    config_path: &Path,
) -> Result<Vec<PathBuf>, LabError> {
    let plan = lab_core::decode_record_json(&c["retirement_plan"])?;
    let mut protected = vec![
        config.capture_root.clone(),
        config.work_root.clone(),
        config_path.into(),
        target.adapter_config.path.clone(),
    ];
    protected.extend_from_slice(adapter_paths);
    for path in [
        plan.pointer("/verification/capture_plan/source_root"),
        plan.pointer("/verification/capture_plan/destination"),
        plan.get("wrapper_root"),
        plan.get("evidence_root"),
    ] {
        protected.push(PathBuf::from(
            path.and_then(Value::as_str)
                .ok_or_else(|| invalid("retirement namespace incomplete"))?,
        ));
    }
    for pin in [
        &config.document,
        &config.enrollment,
        &config.retirement_plan,
        &config.retirement_receipt,
        &config.retirement_completion,
    ]
    .into_iter()
    .chain(config.production_provenance.values())
    {
        protected.push(pin.path.clone());
    }
    for pin in [&config.checker_client, &config.target_layout]
        .into_iter()
        .flatten()
    {
        protected.push(pin.path.clone());
    }
    let doc:core::ActivationDocument=parse(&c["document"])?;
    if staged_mixed::selected_document(&doc) {
        protected.push(config.host_collector_client.as_ref().ok_or_else(||invalid("staged target collector client is absent"))?.path.clone());
    }
    if composite_targets(&doc) {
        let enrollment:Enrollment=parse(&c["enrollment"])?;validate_targets(&doc,&enrollment)?;
        for other in &enrollment.targets {if other.capability_id!=target.capability_id {
            protected.push(other.adapter_config.path.clone());
        }}
    }
    protected.sort();
    protected.dedup();
    Ok(protected)
}
fn observed_alias(layout: &targets::Layout) -> Result<DirectoryIdentity, LabError> {
    paths(&layout.alias.path)?;
    let m = fs::symlink_metadata(&layout.alias.path).map_err(storage)?;
    need(
        m.is_dir() && m.uid() == 0 && m.mode() & 0o022 == 0,
        "target alias is not administrator-owned",
    )?;
    Ok(DirectoryIdentity {
        path: layout.alias.path.clone(),
        device: m.dev(),
        inode: m.ino(),
    })
}
fn mount_bytes() -> Result<Vec<u8>, LabError> {
    need(
        cfg!(target_os = "linux"),
        "production target requires qualified Linux namespace",
    )?;
    let f = fs::File::open("/proc/self/mountinfo").map_err(storage)?;
    let mut b = vec![];
    f.take(1024 * 1024 + 1)
        .read_to_end(&mut b)
        .map_err(storage)?;
    need(b.len() <= 1024 * 1024, "target mount observation too large")?;
    Ok(b)
}
struct OlmoDirectories {
    work: DirectoryIdentity,
    capture: DirectoryIdentity,
}
enum LoadedTarget {
    Tiny(tiny_release::LoadedRelease),
    Fable(crate::provider_release::LoadedRelease),
    Kimi(crate::provider_release::LoadedRelease),
    StagedMixed,
    Olmo(olmo::Originals, Option<OlmoDirectories>),
}
impl LoadedTarget {
    fn ordinary(&self)->Option<(&str,&[u8],&BTreeMap<String,Vec<u8>>)> {
      match self {Self::Tiny(v)=>Some(("tiny",v.interpreter(),v.sources())),Self::Fable(v)=>Some(("fable",v.interpreter(),v.sources())),Self::Kimi(v)=>Some(("kimi",v.interpreter(),v.sources())),Self::StagedMixed|Self::Olmo(..)=>None}
    }
}
struct Selected {
    loaded: LoadedTarget,
    policy: Option<crate::fable_policy::InstalledPolicy>,
    issuer: Option<crate::fable_policy::InstalledIssuer>,
    controls: BTreeMap<String, Vec<u8>>,
    adapter: Vec<u8>,
    protected: Vec<PathBuf>,
    mounts: Vec<u8>,
}
fn replacement_profile(profile: &str) -> bool {
    matches!(profile, REPLACEMENT_OLMO | REPLACEMENT_ROLE)
}
fn check_replacement_controls(layout: &replacement_targets::Layout, config: &Config,
    config_path: &Path, layout_bytes: &[u8]) -> Result<(), LabError> {
    layout.validate()?;
    let name = match config.profile.as_str() {
        REPLACEMENT_OLMO => "activation-verifier.json",
        REPLACEMENT_ROLE => "operational-config.json",
        _ => return Err(invalid("replacement workspace requires its own operational profile")),
    };
    let controls = Path::new("/etc/1sesh/olmo-campaign").join(&layout.window).join("controls");
    need(config_path == controls.join(name)
        && config.target_layout.as_ref().is_some_and(|pin|
            pin.path == controls.join("target-layout.json") && pin.sha256 == hash(layout_bytes))
        && config.work_root == Path::new("/olmo/verifier-work")
        && config.capture_root == Path::new("/olmo/capture"),
        "replacement verifier, private controls or workspace belong to another selection")
}
fn bound_store(v: &FixedOperationalVerifier) -> Result<&BoundReplacementStore, LabError> {
    v.replacement_store.as_deref().ok_or_else(|| invalid("replacement verifier has no enrolled Store"))
}
fn verify_store_paths(s: &ActivationSnapshot, v: &FixedOperationalVerifier, raw: &[u8]) -> Result<(), LabError> {
    let roots = [s.public.root(), s.private.root(), s.archives.root()];
    if replacement_profile(v.profile()) {
        let layout: replacement_targets::Layout = parse(raw)?;
        let anchor = &bound_store(v)?.anchor;
        need(layout.state == anchor.state && layout.ebs_serial == anchor.ebs_serial,
            "replacement target layout selects another Store")?;
        return layout.owns_store(&roots);
    }
    let layout: targets::Layout = parse(raw)?;
    need(roots.iter().all(|root| root.starts_with(layout.alias.path.join("state"))),
        "selected namespace does not own this Store")
}
fn check_window_store(anchor: &StoreAnchor, manager_input: &[u8], window: &ReplacementWindow,
    activation_pins: Option<(&FilePin, &str)>) -> Result<(), LabError> {
    let manager = lab_core::decode_record_json(manager_input)?;
    anchor.verify_retained(&manager["storage"], window)?;
    if let Some((config, window_sha)) = activation_pins {
        let verifier: FilePin = parse(&record(&manager["operational_verifier"])?)?;
        let fence: FilePin = parse(&record(&manager["replacement_window"])?)?;
        need(&verifier == config && fence.sha256 == window_sha,
            "manager input selects another activation verifier or window")?;
    }
    Ok(())
}
#[cfg(target_os="linux")]
pub(super) fn check_role_store(v: &FixedOperationalVerifier, window: &ReplacementWindow) -> Result<(), LabError> {
    let store = bound_store(v)?;
    check_window_store(&store.anchor, &store.manager_input, window, None)
}
fn qualify_replacement_work(v: &FixedOperationalVerifier, raw: &[u8], target: &TargetEnrollment,
    work: &DirectoryIdentity, protected: &[PathBuf], mounts: &[u8]) -> Result<DirectoryIdentity, LabError> {
    let layout: replacement_targets::Layout = parse(raw)?;
    let anchor = &bound_store(v)?.anchor;
    let capture = directory(&layout.require_preserved_capture()?.path)?;
    check_replacement_controls(&layout, &v.config, &v.config_pin.path, raw)?;
    #[cfg(target_os="linux")]
    anchor.recheck_live()?;
    need(cfg!(target_os="linux"), "replacement workspace requires Linux")?;
    qualify_observed_work(&layout, anchor, target, work, Some(&capture), protected, mounts)?;
    Ok(capture)
}
fn qualify_observed_work(layout: &replacement_targets::Layout, anchor: &StoreAnchor,
    target: &TargetEnrollment, work: &DirectoryIdentity, capture: Option<&DirectoryIdentity>,
    protected: &[PathBuf], mounts: &[u8]) -> Result<(), LabError> {
    layout.verify_observed_capture(capture)?;
    need(anchor.ebs_serial == layout.ebs_serial
        && anchor.filesystem_root == Path::new(replacement_targets::STATE_SOURCE),
        "replacement target and opened Store have different physical sources")?;
    for observed in std::iter::once(work).chain(capture) {
        need([&anchor.state, &anchor.database].into_iter().chain(&anchor.roots)
            .all(|item| (item.device, item.inode) != (observed.device, observed.inode)),
            "replacement work or capture directory aliases the Store")?;
    }
    layout.qualify(&anchor.state, target, work, protected, mounts)
}
fn selected(
    v: &FixedOperationalVerifier,
    doc: &core::ActivationDocument,
    enrollment: &Enrollment,
    id: &str,
    full_custody: bool,
) -> Result<Selected, LabError> {
    production_shape(doc)?;
    validate_targets(doc,enrollment)?;
    if provider::selected_for(doc,id) {
        return provider::acquire(v, doc, enrollment, id, full_custody);
    }
    need(
        enrollment.schema_version == 1
            && enrollment.profile == "linux_operational_enrollment_v1"
            && enrollment.handoff_id == doc.handoff_id
            && enrollment.source_records_sha256 == doc.obligation_mapping_sha256
            && enrollment.targets.len() == doc.capabilities.len(),
        "production target enrollment differs",
    )?;
    let controls = if full_custody {
        controls(v)?
    } else {
        // Start checks use current bounded controls, not a repeated historical
        // custody/audit scan. The original proof remains in private archives.
        let mut c = v.controls()?;
        let p = v
            .config
            .target_layout
            .as_ref()
            .ok_or_else(|| invalid("target layout missing"))?;
        c.insert("target_layout".into(), pinned(p, MAX_CONTROL)?);
        c
    };
    validate_targets(doc,enrollment)?;
    if let [core::Capability::Olmo { campaign,.. }] = doc.capabilities.as_slice() {
        let (target,adapter) = v.target(doc,enrollment,id)?;
        let originals = olmo::inspect(&target,campaign,&doc.target_generation,&adapter,|_,pin,max|olmo::installed(pin,max))?;
        let protected=target_paths(&controls,&target,&originals.protected,&v.config,&v.config_pin.path)?;
        let mounts=mount_bytes()?;
        let work = directory(&target.work_root.path)?;
        let observation = if replacement_profile(v.profile()) {
            let layout: replacement_targets::Layout = parse(&controls["target_layout"])?;
            layout.check_campaign(campaign.workspace_readiness_sha256.is_some(), &adapter)?;
            let capture = qualify_replacement_work(v, &controls["target_layout"], &target, &work, &protected, &mounts)?;
            Some(OlmoDirectories { work, capture })
        } else {
            let layout: targets::Layout = parse(&controls["target_layout"])?;
            targets::qualify(&layout, &observed_alias(&layout)?, &target, &work, &protected, &mounts)?;
            None
        };
        return Ok(Selected { loaded:LoadedTarget::Olmo(originals, observation),policy:None,issuer:None,controls,adapter,protected,mounts});
    }
    if staged_mixed::selected_document(doc) && !provider::selected_for(doc, id) {
        // Explicit schema3 target custody; staged resource admission remains
        // mandatory before reservation, claim or start. No local Python substitution.
        let (target,adapter)=staged_mixed::load(v,doc,enrollment,id)?;
        let layout:targets::Layout=parse(&controls["target_layout"])?;
        let protected=target_paths(&controls,&target,&staged_mixed::protected_paths(doc),&v.config,&v.config_pin.path)?;
        let mounts=mount_bytes()?;
        targets::qualify(&layout,&observed_alias(&layout)?,&target,&directory(&target.work_root.path)?,&protected,&mounts)?;
        return Ok(Selected{loaded:LoadedTarget::StagedMixed,policy:None,issuer:None,controls,adapter,protected,mounts});
    }
    let (target, adapter) = v.target(doc, enrollment, id)?;
    if target.adapter_config.path == Path::new(tiny_release::FIXED_SENDER_PATH) {
        // Archived target selection is not a fresh posture/resource observation.
        // Never turn an installed config or an archived readback into a permit.
        return Err(invalid(fixed_host::LIVE_UNAVAILABLE));
    }
    let cfg: tiny_release::Config = parse(&adapter)?;
    let loaded = tiny_release::LoadedRelease::load(&target.adapter_config.path)?;
    need(
        loaded.config_sha256() == target.adapter_config.sha256
            && loaded.work_root() == target.work_root.path,
        "actual Tiny loader binding differs",
    )?;
    let layout: targets::Layout = parse(&controls["target_layout"])?;
    let protected = target_paths(
        &controls,
        &target,
        &[cfg.source_root.into(), cfg.release.executable.into()],
        &v.config,
        &v.config_pin.path,
    )?;
    let mounts = mount_bytes()?;
    targets::qualify(
        &layout,
        &observed_alias(&layout)?,
        &target,
        &directory(&target.work_root.path)?,
        &protected,
        &mounts,
    )?;
    Ok(Selected {
        loaded: LoadedTarget::Tiny(loaded),
        policy: None,
        issuer: None,
        controls,
        adapter,
        protected,
        mounts,
    })
}
pub(super) fn qualified_staged_target(v:&FixedOperationalVerifier,doc:&core::ActivationDocument,enrollment:&Enrollment,id:&str)->Result<(TargetEnrollment,Vec<u8>),LabError>{
    production_shape(doc)?;
    staged_mixed::load(v,doc,enrollment,id)
}

pub(super) fn verify_start_target(
    v: &FixedOperationalVerifier,
    doc: &core::ActivationDocument,
    enrollment: &Enrollment,
    id: &str,
) -> Result<(), LabError> {
    if composite_targets(doc) {
        need(doc.capabilities.iter().any(|c|c.id()==id),"selected composite capability missing")?;
        let choices=doc.capabilities.iter().map(|cap|selected(v,doc,enrollment,cap.id(),false).map(|s|(cap.id(),s))).collect::<Result<Vec<_>,_>>()?;
        cross_choices(doc,enrollment,&choices)?;
    } else {selected(v, doc, enrollment, id, false)?;}
    Ok(())
}

pub(super) fn verify(
    s: ActivationSnapshot,
    v: &FixedOperationalVerifier,
) -> Result<VerifiedActivationCommand, LabError> {
    verify_selected(s,v,None)
}

fn replacement_binding(w:&ReplacementWindow, doc:&core::ActivationDocument,
    controls:&BTreeMap<String,Vec<u8>>)->Result<core::FenceBinding,LabError>{
    let receipt=lab_core::decode_record_json(&controls["retirement_receipt"])?;
    need(doc.profile==core::OLMO_PROFILE && matches!(doc.capabilities.as_slice(),[core::Capability::Olmo{..}])
        && w.activation_sha256==core::document_id(doc)? && w.generation==doc.target_generation
        && w.retirement_receipt_sha256==doc.retirement_receipt_sha256 && hash(&controls["retirement_receipt"])==w.retirement_receipt_sha256
        && w.original_fence.retirement_plan_sha256==doc.retirement_plan_sha256 && w.original_fence.target_release_sha256==doc.target_release_sha256
        && receipt["boot_id"]==w.original_fence.boot_id && receipt["fence_fingerprint"]==w.original_fence.source_fence_fingerprint_sha256,
        "replacement source selection changes historical retirement or OLMo activation")?;
    Ok(w.original_fence.clone())
}

#[cfg(target_os="linux")]
pub(super) fn preflight_replacement(s:&ActivationSnapshot,v:&FixedOperationalVerifier,w:&ReplacementWindow)->Result<(),LabError>{
    let base=controls(v)?;
    let doc:core::ActivationDocument=parse(&base["document"])?;
    let enrollment:Enrollment=parse(&base["enrollment"])?;
    need(s.matches_opening(&doc)?,"successor source or opening differs")?;
    let fence=replacement_binding(w,&doc,&base)?;
    verify_store_paths(s, v, &base["target_layout"])?;
    let bound = bound_store(v)?;
    check_window_store(&bound.anchor, &bound.manager_input, w, None)?;
    provenance::production_joins(&base,&doc,&fence,&s.opening)?;
    verify_start_target(v,&doc,&enrollment,"olmo-three-updates")
}

pub(super) fn retain_replacement(a:&ArchiveStore,refs:&mut BTreeMap<String,core::PrivateRef>,p:&ReplacementAccess)->Result<(),LabError>{
    let (w,c,o)=p.originals();
    for (name,bytes) in [("replacement_fence_window",w),("replacement_fence_challenge",c),("replacement_fence_observation",o)]{
        put(a,refs,name,bytes)?;
    }
    Ok(())
}

pub(super) fn retained_replacement(origin:&Origin,a:&ArchiveStore)->Result<ReplacementWindow,LabError>{
    let w=retained(a,&origin.references,"replacement_fence_window")?;
    let c=retained(a,&origin.references,"replacement_fence_challenge")?;
    let o=retained(a,&origin.references,"replacement_fence_observation")?;
    let head=origin.command.expected_head.as_deref().ok_or_else(||invalid("replacement request head absent"))?;
    crate::replacement_fence_wire::verify_retained(&w,&c,&o,&request_hash(&origin.command)?,head)?;
    let window:ReplacementWindow=parse(&w)?;
    need(window.schema=="olmo-replacement-fence-window/1" && window.generation==origin.generation,
        "replacement source proof generation or activation purpose differs")?;
    Ok(window)
}

pub(super) fn verify_selected(
    s:ActivationSnapshot, v:&FixedOperationalVerifier, replacement:Option<ReplacementAccess>
)->Result<VerifiedActivationCommand,LabError>{
    need((v.config.profile==REPLACEMENT_OLMO)==replacement.is_some(),"incorrect activation source verifier")?;
    let base = v.controls()?;
    let doc: core::ActivationDocument = parse(&base["document"])?;
    production_shape(&doc)?;
    let enrollment: Enrollment = parse(&base["enrollment"])?;
    validate_targets(&doc,&enrollment)?;
    let choices=doc.capabilities.iter().map(|cap|selected(v,&doc,&enrollment,cap.id(),true).map(|chosen|(cap.id(),chosen))).collect::<Result<Vec<_>,_>>()?;
    cross_choices(&doc,&enrollment,&choices)?;
    let chosen=&choices[0].1;
    for (_,other) in &choices {need(other.controls==chosen.controls,"composite controls changed between target acquisitions")?;}
    need(
        chosen.controls["document"] == base["document"]
            && chosen.controls["enrollment"] == base["enrollment"],
        "production selection changed",
    )?;
    verify_store_paths(&s, v, &chosen.controls["target_layout"])?;
    let fence=if let Some(access)=&replacement{
        access.check(&s.command)?;
        let window = access.selected_window()?;
        let bound = bound_store(v)?;
        check_window_store(&bound.anchor, &bound.manager_input, &window,
            Some((&v.config_pin, &hash(access.originals().0))))?;
        bound.anchor.verify_archived_roots(&s.archives)?;
        replacement_binding(&window,&doc,&chosen.controls)?
    }else{
        let checker=v.checker.as_ref().ok_or_else(||invalid("production checker missing"))?;
        linux_binding(checker.expected(),&doc,&chosen.controls)?
    };
    provenance::production_joins(&chosen.controls, &doc, &fence, &s.opening)?;
    let (raw_inventory, rows) = inventory(&s.opening, &s.archives)?;
    need(
        hash(&raw_inventory) == doc.custody_index_sha256,
        "production original inventory differs",
    )?;
    let mut refs = BTreeMap::new();
    for (name, b) in &chosen.controls {
        put(&s.archives, &mut refs, name, b)?;
    }
    put(
        &s.archives,
        &mut refs,
        "verifier_config",
        &pinned(&v.config_pin, MAX_CONTROL)?,
    )?;
    put(
        &s.archives,
        &mut refs,
        "verifier_config_path",
        &record(&v.config_pin.path)?,
    )?;
    for (id,chosen) in &choices {
    put(&s.archives, &mut refs, &target_role(&doc,"target_mounts",id), &chosen.mounts)?;
    put(
        &s.archives,
        &mut refs,
        &target_role(&doc,"target_protected_paths",id),
        &record(&chosen.protected)?,
    )?;
    put(
        &s.archives,
        &mut refs,
        &format!("target_{id}"),
        &chosen.adapter,
    )?;
    if let LoadedTarget::Olmo(originals, observation) = &chosen.loaded {
        for (name,body) in &originals.bytes { put(&s.archives,&mut refs,name,body)?; }
        if let Some(dirs) = observation {
            let bound = bound_store(v)?;
            put(&s.archives, &mut refs, "replacement_manager_input", &bound.manager_input)?;
            put(&s.archives, &mut refs, "replacement_store_observation", &record(&bound.anchor)?)?;
            put(&s.archives, &mut refs, "replacement_work_observation", &record(&dirs.work)?)?;
            put(&s.archives, &mut refs, "replacement_capture_observation", &record(&dirs.capture)?)?;
        }
    } else if let Some((prefix,interpreter,sources))=chosen.loaded.ordinary() {
        put(&s.archives,&mut refs,&format!("{prefix}_interpreter"),interpreter)?;
        for(name,body)in sources {put(&s.archives,&mut refs,&format!("{prefix}_source:{name}"),body)?;}
    } else {
        staged_mixed::retain(&s.archives,&chosen.adapter,unsafe{libc::geteuid()},&mut refs)?;
    }
    if let Some(policy) = &chosen.policy {
        put(
            &s.archives,
            &mut refs,
            "fable_policy_original",
            &policy.original()?,
        )?;
    }
    if let Some(issuer)=&chosen.issuer {put(&s.archives,&mut refs,"fable_issuer_original",&issuer.original()?)?;}
    }
    for row in rows {
        let b = regular(
            &v.config.capture_root.join("artifacts").join(&row.sha256),
            128 * 1024 * 1024,
            true,
        )?;
        need(
            hash(&b) == row.sha256 && b.len() as u64 == row.size_bytes,
            "production original artifact missing or corrupt",
        )?;
        put(
            &s.archives,
            &mut refs,
            &format!("legacy_{}", row.sha256),
            &b,
        )?;
    }
    // Obtain the fresh non-cloneable observation after large custody work.
    // Retained replay never constructs or refreshes this capability.
    let current=if let Some(access)=&replacement{
        access.check(&s.command)?;
        if let LoadedTarget::Olmo(_, Some(dirs)) = &chosen.loaded {
            let target = &enrollment.targets[0];
            let current_work = directory(&target.work_root.path)?;
            need(current_work == dirs.work, "replacement workspace changed during custody")?;
            let current_capture = qualify_replacement_work(v, &chosen.controls["target_layout"], target,
                &current_work, &chosen.protected, &mount_bytes()?)?;
            need(current_capture == dirs.capture, "replacement capture changed during custody")?;
        }
        None
    }else{Some(s.observe_current_access(v)?)};
    for (_,chosen) in &choices {
        if let Some(policy)=&chosen.policy {policy.check()?;}
        if let Some(issuer)=&chosen.issuer {issuer.check()?;}
    }
    need(
        current.as_ref().is_none_or(|observed|observed.fence==fence) && controls(v)? == chosen.controls,
        "production selection changed during custody",
    )?;
    if let Some(current)=&current {
    let pin = v
        .config
        .checker_client
        .as_ref()
        .ok_or_else(|| invalid("checker client missing"))?;
    let client = regular(&pin.path, MAX_CONTROL, false)?;
    need(
        hash(&client) == pin.sha256
            && hash(&client) == current.observation.client_enrollment_sha256(),
        "checker client changed",
    )?;
    put(&s.archives, &mut refs, "checker_client", &client)?;
    put(
        &s.archives,
        &mut refs,
        "checker_response",
        current.observation.response_bytes(),
    )?;
    } else if let Some(access)=&replacement {
        retain_replacement(&s.archives,&mut refs,access)?;
    }
    let source = source_records_sha256(&s.source_records)?;
    let origin = Origin {
        schema_version: 1,
        profile: v.config.profile.clone(),
        command: s.command.clone(),
        generation: s.generation.clone(),
        opening_sha256: s.opening.handoff_id.clone(),
        source_records_sha256: source,
        references: refs,
        evidence: core::Evidence::Activate {
            document: doc,
            fence,
            origin_sha256: String::new(),
            private_objects: vec![],
        },
    };
    let raw = record(&origin)?;
    let saved = s.private.put(&raw).map_err(storage)?;
    if let Some(current)=&current{current.matches(&s.command,&s.generation)?;}
    if let Some(access)=&replacement{access.check(&s.command)?;}
    Ok(VerifiedActivationCommand {
        command: s.command,
        generation: s.generation,
        private_root: s.private.root().into(),
        archive_root: s.archives.root().into(),
        committed: CommitEvidence {
            evidence: final_evidence(&origin, &saved.sha256, raw.len() as u64)?,
            origin_sha256: saved.sha256,
        },
        current_access: current,
        replacement_access: replacement,
    })
}

fn archived_layout_version(raw: &[u8], refs: &BTreeMap<String, core::PrivateRef>) -> Result<u64, LabError> {
    let version = lab_core::decode_record_json(raw)?["schema_version"].as_u64()
        .ok_or_else(|| invalid("archived target layout version absent"))?;
    let evidence = ["replacement_manager_input", "replacement_store_observation", "replacement_work_observation"];
    let count = evidence.iter().filter(|&&key| refs.contains_key(key)).count();
    let capture = refs.contains_key("replacement_capture_observation");
    need(match version {
        1 => count == 0 && !capture,
        2 => count == evidence.len() && !capture,
        3 | 4 => count == evidence.len() && capture,
        _ => false,
    },
        "archived physical evidence and target layout version differ")?;
    Ok(version)
}
fn replay_replacement_target(origin: &Origin, a: &ArchiveStore, config_path: &Path,
    layout_raw: &[u8], target: &TargetEnrollment, protected: &[PathBuf], mounts: &[u8]) -> Result<(), LabError> {
    need(origin.profile == REPLACEMENT_OLMO && target.capability_id == "olmo-three-updates",
        "replacement target layout used outside OLMo recovery")?;
    let refs = &origin.references;
    let layout: replacement_targets::Layout = parse(layout_raw)?;
    let anchor: StoreAnchor = parse(&retained(a, refs, "replacement_store_observation")?)?;
    let work: DirectoryIdentity = parse(&retained(a, refs, "replacement_work_observation")?)?;
    let capture: Option<DirectoryIdentity> = if layout.is_preserved_capture() {
        Some(parse(&retained(a, refs, "replacement_capture_observation")?)?)
    } else {
        None
    };
    let manager_input = retained(a, refs, "replacement_manager_input")?;
    let window = retained_replacement(origin, a)?;
    let config = retained(a, refs, "verifier_config")?;
    check_replacement_controls(&layout, &parse(&config)?, config_path, layout_raw)?;
    let cfg_pin = FilePin { path: config_path.into(), sha256: hash(&config) };
    check_window_store(&anchor, &manager_input, &window,
        Some((&cfg_pin, &refs["replacement_fence_window"].sha256)))?;
    anchor.verify_archived_roots(a)?;
    let roots = anchor.roots.each_ref().map(|dir| dir.path.as_path());
    layout.owns_store(&roots)?;
    qualify_observed_work(&layout, &anchor, target, &work, capture.as_ref(), protected, mounts)
}
pub(super) fn replay(
    origin: &Origin,
    opening: &lab_core::handoff::HandoffData,
    a: &ArchiveStore,
) -> Result<(), LabError> {
    let core::Evidence::Activate {
        document: doc,
        fence,
        ..
    } = &origin.evidence
    else {
        return Err(invalid("production activation evidence missing"));
    };
    production_shape(doc)?;
    let refs = &origin.references;
    let mut controls = BTreeMap::new();
    for name in provenance::REQUIRED_EVIDENCE.iter().map(|s| s.name).chain([
        "document",
        "enrollment",
        "target_layout",
    ]) {
        controls.insert(name.into(), retained(a, refs, name)?);
    }
    need(
        parse::<core::ActivationDocument>(&controls["document"])? == *doc
            && hash(&controls["document"]) == core::document_id(doc)?,
        "retained production document differs",
    )?;
    let enrollment: Enrollment = parse(&controls["enrollment"])?;
    need(
        hash(&controls["enrollment"]) == doc.enrollment_sha256
            && enrollment.source_records_sha256 == origin.source_records_sha256
            && enrollment.schema_version == 1
            && enrollment.profile == "linux_operational_enrollment_v1"
            && enrollment.handoff_id == doc.handoff_id
            && enrollment.targets.len() == doc.capabilities.len(),
        "retained target selection differs",
    )?;
    validate_targets(doc,&enrollment)?;
    let config: Config = parse(&retained(a, refs, "verifier_config")?)?;
    validate_config(&config)?;
    need(
        config.profile == origin.profile && matches!(config.profile.as_str(), LINUX_CHECKER | REPLACEMENT_OLMO),
        "retained verifier profile differs",
    )?;
    control_pins(&config, &controls)?;
    need(
        doc.obligation_mapping_sha256 == origin.source_records_sha256,
        "retained production source mapping differs",
    )?;
    let config_path: PathBuf = parse(&retained(a, refs, "verifier_config_path")?)?;
    let checker = if config.profile == LINUX_CHECKER {
        let raw = retained(a, refs, "checker_client")?;
        let c: ClientEnrollment = parse(&raw)?;
        Some((raw,c))
    } else {
        need(matches!(doc.capabilities.as_slice(), [core::Capability::Olmo{..}])
            && !refs.contains_key("checker_client") && !refs.contains_key("checker_response"),
            "replacement activation mixes verifier profiles")?;
        None
    };
    let client_uid = || checker.as_ref().map(|(_,c)|c.client_uid)
        .ok_or_else(||invalid("target requires the original local checker"));
    // The two layouts have different physical evidence. Select by the pinned
    // schema before parsing; an invalid replacement can never fall back to v1.
    let layout_version = archived_layout_version(&controls["target_layout"], refs)?;
    let mut replayed_targets=Vec::new();
    for cap in &doc.capabilities {
    let id=cap.id();let target=enrollment.targets.iter().find(|t|t.capability_id==id).ok_or_else(||invalid("retained target missing"))?;
    let adapter_bytes = retained(a, refs, &format!("target_{id}"))?;
    need(
        hash(&adapter_bytes) == target.adapter_config.sha256,
        "retained adapter differs",
    )?;
    need(!matches!(target.adapter_config.path.to_str(), Some(tiny_release::MIXED_SENDER_PATH | tiny_release::POLICY_SENDER_PATH)) || staged_mixed::selected_document(doc),
        "mixed host requires explicit staged production replay")?;
    let adapter_paths = if let core::Capability::Olmo {campaign,..} = cap {
        if matches!(layout_version, 2..=4) {
            let layout: replacement_targets::Layout = parse(&controls["target_layout"])?;
            layout.check_campaign(campaign.workspace_readiness_sha256.is_some(), &adapter_bytes)?;
        }
        olmo::inspect(target,campaign,&doc.target_generation,&adapter_bytes,
            |name,_,_|retained(a,refs,name))?.protected
    } else if staged_mixed::selected_document(doc) && matches!(cap,core::Capability::Tiny{..}) {
        staged_mixed::replay(doc,target,&adapter_bytes,client_uid()?,a,refs)?
    } else if provider::selected_for(doc,id) {
        provider::replay(doc, target, &adapter_bytes, a, refs)?
    } else {
        let (release, adapter_paths) =
            if target.adapter_config.path == Path::new(tiny_release::FIXED_SENDER_PATH) {
                let sender = tiny_release::FixedSenderConfig::parse(&adapter_bytes)?;
                need(
                    sender.profile == tiny_release::FIXED_V2
                        && sender.work_root == target.work_root.path,
                    "retained fixed Tiny target differs",
                )?;
                fixed_host::replay(&sender, client_uid()?, a, refs)?;
                (sender.release, fixed_host::protected_paths())
            } else {
                let adapter: tiny_release::Config = parse(&adapter_bytes)?;
                need(
                    adapter.schema_version == 1
                        && adapter.work_root == target.work_root.path.to_str().unwrap_or(""),
                    "retained Tiny target differs",
                )?;
                tiny_release::validate_release(&adapter.release)?;
                let paths = vec![
                    adapter.source_root.into(),
                    PathBuf::from(&adapter.release.executable),
                ];
                (adapter.release, paths)
            };
        let core::Capability::Tiny {
            adapter_release_sha256,
            ..
        } = cap
        else {
            unreachable!()
        };
        need(
            &release.release_sha256 == adapter_release_sha256,
            "retained Tiny release differs",
        )?;
        need(
            hash(&retained(a, refs, "tiny_interpreter")?) == release.interpreter_sha256,
            "retained interpreter differs",
        )?;
        for name in tiny_release::SOURCE_FILES {
            need(
                hash(&retained(a, refs, &format!("tiny_source:{name}"))?)
                    == release.source_sha256[name],
                "retained Tiny source differs",
            )?;
        }
        adapter_paths
    };
    let protected = target_paths(&controls, target, &adapter_paths, &config, &config_path)?;
    need(
        retained(a, refs, &target_role(doc,"target_protected_paths",id))? == record(&protected)?,
        "retained target exclusions differ",
    )?;
    let mounts = retained(a,refs,&target_role(doc,"target_mounts",id))?;
    if matches!(layout_version, 2..=4) {
        need(config.profile == REPLACEMENT_OLMO && matches!(cap, core::Capability::Olmo{..}),
            "replacement target layout used outside OLMo recovery")?;
        replay_replacement_target(origin, a, &config_path, &controls["target_layout"],
            target, &protected, &mounts)?;
    } else {
        let layout: targets::Layout = parse(&controls["target_layout"])?;
        if composite_targets(doc) && provider::selected_for(doc,id) {
            targets::qualify_provider_workspace(&layout, &layout.alias, target, &target.work_root, &protected, &mounts)?;
        } else {
            targets::qualify(&layout, &layout.alias, target, &target.work_root, &protected, &mounts)?;
        }
    }
    if composite_targets(doc) {
        replayed_targets.push((id.to_string(), protected, mounts));
    }
    }
    if composite_targets(doc) {
        let layout: targets::Layout = parse(&controls["target_layout"])?;
        composite_cross_targets(doc,&enrollment,&layout,&layout.alias,&replayed_targets)?;
    }
    if let Some((client_raw,client))=checker {
    need(
        config
            .checker_client
            .as_ref()
            .is_some_and(|p| p.sha256 == hash(&client_raw)),
        "retained checker client differs",
    )?;
    need(
        linux_binding(&client.expected, doc, &controls)? == *fence,
        "retained production fence differs",
    )?;
    let response = retained(a, refs, "checker_response")?;
    let observed = crate::retired_source_checker::verify_retained_response(
        &client_raw,
        &response,
        &request_hash(&origin.command)?,
    )?;
    need(
        observed.target_generation == origin.generation,
        "retained checker generation differs",
    )?;
    } else {
        let window=retained_replacement(origin,a)?;
        need(replacement_binding(&window,doc,&controls)?==*fence,
            "retained replacement predecessor fence differs")?;
    }
    provenance::production_joins(&controls, doc, fence, opening)?;
    let (raw, rows) = inventory(opening, a)?;
    need(
        hash(&raw) == doc.custody_index_sha256,
        "retained production inventory differs",
    )?;
    for row in rows {
        let b = retained(a, refs, &format!("legacy_{}", row.sha256))?;
        need(
            hash(&b) == row.sha256 && b.len() as u64 == row.size_bytes,
            "retained production original differs",
        )?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "activation_composite_tests.rs"]
mod composite_tests;

#[cfg(test)]
mod replacement_replay_tests {
    use super::*;

    #[test]
    fn gpu_activation_archived_observation_reopens_for_its_original_request_and_generation() {
        let generated:Value=serde_json::from_slice(include_bytes!("replacement_storage/cloud_fence_generated.json")).unwrap();
        let w=&generated["window"];
        let predecessor="e".repeat(64);
        let reason="a".repeat(64);
        let mut challenge=generated["challenge"].clone();
        let command=Envelope{schema_version:2,command_id:"generated-revocation".into(),
            command_type:"authority.handoff_revoke".into(),expected_head:challenge["head"].as_str().map(str::to_owned),
            preconditions:[("authority_activation_current:example".into(),1)].into(),
            payload:json!({"activation_id":predecessor,"reason_sha256":reason})};
        challenge["action_sha256"]=json!(request_hash(&command).unwrap());
        let mut observation=generated["observation"].clone();
        observation["challenge_sha256"]=json!(hash(&record(&challenge).unwrap()));
        let dir=tempfile::tempdir().unwrap();
        let path=dir.path().join("private-archives");
        let archive=ArchiveStore::create(&path).unwrap();
        let mut references=BTreeMap::new();
        for(name,value)in [("replacement_fence_window",w),("replacement_fence_challenge",&challenge),
            ("replacement_fence_observation",&observation)] {
            put(&archive,&mut references,name,&record(value).unwrap()).unwrap();
        }
        let mut origin=Origin{schema_version:1,profile:REPLACEMENT_OLMO.into(),command,
            generation:w["generation"].as_str().unwrap().into(),opening_sha256:"a".repeat(64),
            source_records_sha256:"b".repeat(64),references,evidence: core::Evidence::Revoke{
                reason_sha256:reason,size_bytes:27,origin_sha256:String::new(),private_objects:vec![]}};
        drop(archive);
        let reopened=ArchiveStore::open(&path).unwrap();
        assert_eq!(retained_replacement(&origin,&reopened).unwrap().activation_sha256,w["activation_sha256"]);
        origin.generation="different-generation".into();
        assert!(retained_replacement(&origin,&reopened).is_err());
        origin.generation=w["generation"].as_str().unwrap().into();
        origin.command.command_id="different-action".into();
        assert!(retained_replacement(&origin,&reopened).is_err());
    }
}
