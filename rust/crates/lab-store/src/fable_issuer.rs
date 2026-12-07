//! Static account/cost issuer custody for explicit composite activation only.
//! It contains no future request, checkpoint, or paid session authority.
use super::*;

pub(crate) const ISSUER_PATH: &str = "/etc/research-lab/fable-owned-issuer-v1.json";
pub(crate) const ISSUER_ROOT: &str = "/etc/research-lab/fable-owned-issuer-v1";
pub(crate) const SESSIONS_ROOT: &str = "/etc/research-lab/fable-owned-sessions-v1";
const ISSUER_PROFILE: &str = "fixed_direct_fable_owned_issuer_v1";
const ISSUER_ORIGINAL: &str = "qualified_direct_fable_owned_issuer_original_v1";
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WindowOwner {
    investigator_id: String,
    context_id: String,
    initial_request_sha256: String,
    prepared_request_sha256: String,
    first_turn_index: u32,
    maximum_calls: u32,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Issuer {
    schema_version: u32,
    profile: String,
    generation: String,
    handoff_id: String,
    budget_id: String,
    capability_id: String,
    target_enrollment_sha256: String,
    sender_config_sha256: String,
    adapter_release_sha256: String,
    account_reference: String,
    organization_id: String,
    workspace_id: String,
    maximum_output_tokens: u32,
    maximum_request_bytes: u64,
    maximum_timeout_seconds: u32,
    reservation_nano_usd: Money,
    maximum_turns: u32,
    aggregate_reservation_nano_usd: Money,
    valid_from_unix_seconds: u64,
    valid_until_unix_seconds: u64,
    originals: BTreeMap<String, String>,
    #[serde(default,skip_serializing_if="Vec::is_empty")]
    window_owners: Vec<WindowOwner>,
}
fn validate_window(p: &Issuer) -> Result<(), LabError> {
    if p.schema_version==1 {
        return need(p.profile==ISSUER_PROFILE && p.window_owners.is_empty(),"legacy Fable issuer terms differ");
    }
    need(p.schema_version==2 && p.profile=="fixed_direct_fable_window_issuer_v2" &&
        !p.window_owners.is_empty() && p.window_owners.len()<=p.maximum_turns as usize,
        "invalid Fable renewal issuer")?;
    let mut owners=std::collections::BTreeSet::new();
    let mut requests=std::collections::BTreeSet::new();
    let mut calls=0u32;
    for row in &p.window_owners {
        lab_core::validate_id(&row.investigator_id)?;
        lab_core::validate_id(&row.context_id)?;
        lab_core::validate_digest(&row.initial_request_sha256)?;
        lab_core::validate_digest(&row.prepared_request_sha256)?;
        need(owners.insert(&row.investigator_id) && requests.insert(&row.prepared_request_sha256)
            && row.prepared_request_sha256!=row.initial_request_sha256
            && row.first_turn_index>0 && row.maximum_calls>0
            && row.first_turn_index.checked_add(row.maximum_calls).is_some_and(|n|n<=lab_core::investigator::MAX_ALLOWANCE),
            "Fable renewal owner duplicated or invalid")?;
        calls=calls.checked_add(row.maximum_calls).ok_or_else(||error("invalid Fable gross renewal"))?;
    }
    need(calls==p.maximum_turns,"owner allocations must partition issuer window")
}
fn issuer_terms(p: &Issuer, objects: &BTreeMap<String, Vec<u8>>) -> Result<String, LabError> {
    validate_window(p)?;
    need(
        p.originals.len() == 9
            && objects.len() == 9
            && !objects.contains_key("request"),
        "Fable static issuer schema/roles differ",
    )?;
    for role in ROLES.into_iter().filter(|r| *r != "request") {
        let raw = objects
            .get(role)
            .ok_or_else(|| error("Fable issuer original missing"))?;
        need(
            p.originals.get(role) == Some(&sha(raw)),
            "Fable issuer original differs",
        )?;
    }
    for id in [
        &p.generation,
        &p.handoff_id,
        &p.budget_id,
        &p.capability_id,
        &p.account_reference,
        &p.organization_id,
        &p.workspace_id,
    ] {
        lab_core::validate_id(id)?;
    }
    for hash in [
        &p.target_enrollment_sha256,
        &p.sender_config_sha256,
        &p.adapter_release_sha256,
    ] {
        lab_core::validate_digest(hash)?;
    }
    need(
        (1..=65536).contains(&p.maximum_output_tokens)
            && (1..=4 * 1024 * 1024).contains(&p.maximum_request_bytes)
            && (1..=3600).contains(&p.maximum_timeout_seconds)
            && (2..=lab_core::investigator::MAX_ALLOWANCE).contains(&p.maximum_turns)
            && p.valid_from_unix_seconds < p.valid_until_unix_seconds
            && p.valid_until_unix_seconds - p.valid_from_unix_seconds <= 86400
            && p.reservation_nano_usd.get()
                >= 11_000_000_000 + 55_000 * i64::from(p.maximum_output_tokens)
            && p.reservation_nano_usd
                .get()
                .checked_mul(i64::from(p.maximum_turns))
                == Some(p.aggregate_reservation_nano_usd.get()),
        "Fable static issuer finite ceilings differ",
    )?;
    account_terms(
        objects,
        &p.originals,
        &p.organization_id,
        &p.workspace_id,
        p.valid_from_unix_seconds,
        p.valid_until_unix_seconds,
    )
}
fn capability(
    p: &Issuer,
    hash: &str,
    doc: &a::ActivationDocument,
    cap: &a::Capability,
    sender: &provider_release::Config,
) -> Result<(), LabError> {
    let a::Capability::Provider {
        capability_id,
        route,
        model,
        continuation_format,
        target_enrollment_sha256,
        adapter_release_sha256,
        account_reference,
        cost_bound_policy_sha256,
        maximum_output_tokens,
        maximum_request_bytes,
        maximum_timeout_seconds,
        minimum_reservation_nano_usd,
        maximum_reservation_nano_usd,
    } = cap
    else {
        return Err(error("Fable issuer Provider required"));
    };
    need(
        a::is_composite(doc)
            && doc.provenance_profile == "fixed_linux_retirement_v1"
            && p.generation == doc.target_generation
            && p.handoff_id == doc.handoff_id
            && p.budget_id == doc.budget_id
            && route == "anthropic_direct"
            && model == "claude-fable-5-1"
            && continuation_format == "anthropic_messages_v1"
            && capability_id == &p.capability_id
            && target_enrollment_sha256 == &p.target_enrollment_sha256
            && adapter_release_sha256 == &p.adapter_release_sha256
            && account_reference == &p.account_reference
            && cost_bound_policy_sha256 == hash
            && maximum_output_tokens == &p.maximum_output_tokens
            && maximum_request_bytes == &p.maximum_request_bytes
            && maximum_timeout_seconds == &p.maximum_timeout_seconds
            && minimum_reservation_nano_usd == &p.reservation_nano_usd
            && maximum_reservation_nano_usd == &p.reservation_nano_usd
            && sender.schema_version == 2
            && sender.release.schema_version == 2
            && sender.release.transport_profile == lab_core::provider::LIVE_TRANSPORT_PROFILE
            && sender.fixture_file.is_none()
            && sender.release.fixture_sha256.is_none()
            && sender.credentials.len() == 1
            && sender.release.account_references.len() == 1
            && sender.release.account_references.get("anthropic_direct")
                == Some(&p.account_reference)
            && sender.release.release_sha256 == p.adapter_release_sha256
            && sender
                .credentials
                .get("anthropic_direct")
                .is_some_and(|c| c.account_reference == p.account_reference),
        "Fable static issuer capability/authority differs",
    )
}
pub(crate) struct InstalledIssuer {
    issuer: Issuer,
    selection: Held,
    objects: BTreeMap<String, Held>,
    sender: Vec<u8>,
    credential: PathBuf,
    credential_sha256: String,
}
impl InstalledIssuer {
    pub(crate) fn load(
        doc: &a::ActivationDocument,
        cap: &a::Capability,
        sender: &provider_release::LoadedRelease,
    ) -> Result<Self, LabError> {
        let a::Capability::Provider {
            cost_bound_policy_sha256,
            ..
        } = cap
        else {
            return Err(error("Fable issuer capability absent"));
        };
        let selection = held(Path::new(ISSUER_PATH), cost_bound_policy_sha256, true)?;
        let issuer: Issuer = parse(&selection.raw)?;
        let mut objects: BTreeMap<String, Held> = BTreeMap::new();
        for role in ROLES.into_iter().filter(|r| *r != "request") {
            let hash = issuer
                .originals
                .get(role)
                .ok_or_else(|| error("Fable issuer role missing"))?;
            objects.insert(
                role.into(),
                held(&Path::new(ISSUER_ROOT).join(role), hash, true)?,
            );
        }
        let raw = objects
            .iter()
            .map(|(k, v)| (k.clone(), v.raw.clone()))
            .collect();
        let credential_sha256 = issuer_terms(&issuer, &raw)?;
        capability(&issuer, &sha(&selection.raw), doc, cap, sender.config())?;
        need(
            sender.config_sha256() == issuer.sender_config_sha256,
            "Fable issuer sender changed",
        )?;
        let credential = sender
            .config()
            .credentials
            .get("anthropic_direct")
            .ok_or_else(|| error("Fable credential route absent"))?
            .credential_file
            .clone()
            .into();
        let value = Self {
            issuer,
            selection,
            objects,
            sender: sender.config_bytes().to_vec(),
            credential,
            credential_sha256,
        };
        value.check()?;
        Ok(value)
    }
    pub(crate) fn check(&self) -> Result<(), LabError> {
        self.selection.file.check()?;
        for object in self.objects.values() {
            object.file.check()?;
        }
        let wall = now()?;
        need(
            wall >= self.issuer.valid_from_unix_seconds
                && wall < self.issuer.valid_until_unix_seconds
                && token_digest(&self.credential)? == self.credential_sha256,
            "Fable issuer time/credential changed",
        )
    }
    pub(crate) fn original(&self) -> Result<Vec<u8>, LabError> {
        self.check()?;
        let observed = monotonic()?;
        let wall = now()?;
        let remaining = self
            .issuer
            .valid_until_unix_seconds
            .checked_sub(wall)
            .filter(|n| *n > 0)
            .ok_or_else(|| error("Fable issuer expired"))?;
        record(&Original {
            schema_version: 1,
            profile: ISSUER_ORIGINAL.into(),
            policy: Raw::new(&self.selection.raw),
            policy_stamp: Stamp::new(&self.selection)?,
            objects: self
                .objects
                .iter()
                .map(|(k, v)| (k.clone(), Raw::new(&v.raw)))
                .collect(),
            stamps: self
                .objects
                .iter()
                .map(|(k, v)| Ok((k.clone(), Stamp::new(v)?)))
                .collect::<Result<_, LabError>>()?,
            sender: Raw::new(&self.sender),
            observed_unix_seconds: wall,
            observed_monotonic_ns: observed,
            deadline_monotonic_ns: observed
                .checked_add(remaining.min(5) * 1_000_000_000)
                .ok_or_else(|| error("Fable issuer deadline overflow"))?,
        })
    }
}
fn retained(raw: &[u8]) -> Result<(Original, Issuer, String), LabError> {
    let original: Original = serde_json::from_value(lab_core::decode_record_json(raw)?)
        .map_err(|_| error("Fable issuer original schema"))?;
    let policy_raw = original.policy.bytes()?;
    let p: Issuer = parse(&policy_raw)?;
    let objects = original
        .objects
        .iter()
        .map(|(n, r)| Ok((n.clone(), r.bytes()?)))
        .collect::<Result<BTreeMap<_, _>, LabError>>()?;
    let credential = issuer_terms(&p, &objects)?;
    original.policy_stamp.verify(&policy_raw)?;
    need(
        original.schema_version == 1
            && original.profile == ISSUER_ORIGINAL
            && original.stamps.len() == objects.len()
            && original.observed_unix_seconds >= p.valid_from_unix_seconds
            && original.observed_unix_seconds < p.valid_until_unix_seconds
            && original.observed_monotonic_ns > 0
            && original.deadline_monotonic_ns > original.observed_monotonic_ns
            && original.deadline_monotonic_ns - original.observed_monotonic_ns <= 5_000_000_000,
        "Fable issuer retained interval differs",
    )?;
    for (n, b) in objects {
        original
            .stamps
            .get(&n)
            .ok_or_else(|| error("Fable issuer retained stamp absent"))?
            .verify(&b)?;
    }
    need(
        sha(&original.sender.bytes()?) == p.sender_config_sha256,
        "Fable issuer retained sender differs",
    )?;
    Ok((original, p, credential))
}
pub(crate) fn verify_activation(
    raw: &[u8],
    doc: &a::ActivationDocument,
    cap: &a::Capability,
    sender: &[u8],
) -> Result<(), LabError> {
    a::validate_document(doc)?;
    let (original, p, _) = retained(raw)?;
    need(
        original.sender.bytes()? == sender,
        "Fable issuer original sender differs",
    )?;
    capability(
        &p,
        &original.policy.sha256,
        doc,
        cap,
        &provider_release::config_document(sender)?,
    )
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionPolicy {
    schema_version: u32,
    profile: String,
    issuer_sha256: String,
    enrollment_template: Value,
}
fn session_matches(
    p: &SessionPolicy,
    raw: &[u8],
    issuer: &Issuer,
    issuer_hash: &str,
    d: &paid::EnrollmentDocument,
) -> Result<(), LabError> {
    paid::validate_document(d)?;
    let paid::Selection::SessionProvider {
        capability_id,
        target_enrollment_sha256,
        adapter_release_sha256,
        maximum_output_tokens,
        issuer_sha256,
        issuer_aggregate_reservation_nano_usd,
        maximum_turns,
        investigator_id, context_id, initial_request_sha256,
    } = &d.selection
    else {
        return Err(error("Fable late session selection required"));
    };
    let allowed=if let Some(window)=&d.fable_window {
        issuer.schema_version==2 && issuer.window_owners.iter().any(|row| {
            row.investigator_id==*investigator_id && row.context_id==*context_id
                && row.initial_request_sha256==*initial_request_sha256
                && row.first_turn_index==window.first_turn_index && row.prepared_request_sha256==window.prepared_request_sha256
                && issuer.reservation_nano_usd.get().checked_mul(row.maximum_calls.into())==Some(d.aggregate_reservation_nano_usd.get())
        })
    } else {
        issuer.schema_version==1 && *maximum_turns<=issuer.maximum_turns
    };
    need(
        allowed && p.schema_version == 1
            && p.profile == "fixed_direct_fable_session_policy_v1"
            && p.issuer_sha256 == issuer_hash
            && issuer_sha256 == issuer_hash
            && *issuer_aggregate_reservation_nano_usd == issuer.aggregate_reservation_nano_usd
            && sha(raw) == d.cost_policy_sha256
            && d.generation == issuer.generation
            && d.handoff_id == issuer.handoff_id
            && d.budget_id == issuer.budget_id
            && d.account_reference == issuer.account_reference
            && d.sender_config_sha256 == issuer.sender_config_sha256
            && capability_id == &issuer.capability_id
            && target_enrollment_sha256 == &issuer.target_enrollment_sha256
            && adapter_release_sha256 == &issuer.adapter_release_sha256
            && *maximum_output_tokens <= issuer.maximum_output_tokens
            && d.maximum_request_bytes <= issuer.maximum_request_bytes
            && d.maximum_timeout_seconds <= issuer.maximum_timeout_seconds
            && d.maximum_reservation_nano_usd == issuer.reservation_nano_usd
            && d.aggregate_reservation_nano_usd <= issuer.aggregate_reservation_nano_usd
            && d.valid_from_unix_seconds >= issuer.valid_from_unix_seconds
            && d.valid_until_unix_seconds <= issuer.valid_until_unix_seconds,
        "Fable session is not a restriction of its selected issuer",
    )?;
    let mut template = p.enrollment_template.clone();
    let fields = template
        .as_object_mut()
        .ok_or_else(|| error("Fable session enrollment template"))?;
    need(
        !fields.contains_key("cost_policy_sha256"),
        "Fable session template contains circular digest",
    )?;
    fields.insert("cost_policy_sha256".into(), json!(sha(raw)));
    need(
        template == serde_json::to_value(d).map_err(storage)?,
        "Fable session exact activation/enrollment changed",
    )
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SessionOriginal {
    schema_version: u32,
    profile: String,
    issuer: Raw,
    session: Raw,
    session_stamp: Stamp,
    activation: a::ActivationDocument,
    initial_request: Raw,
}
pub(super) struct InstalledSession {
    issuer: InstalledIssuer,
    selection: Held,
    document: paid::EnrollmentDocument,
}
impl InstalledSession {
    fn load(issuer: InstalledIssuer, d: &paid::EnrollmentDocument) -> Result<Self, LabError> {
        lab_core::validate_digest(&d.cost_policy_sha256)?;
        let selection = held(
            &Path::new(SESSIONS_ROOT).join(format!("{}.json", d.cost_policy_sha256)),
            &d.cost_policy_sha256,
            true,
        )?;
        let policy: SessionPolicy = parse(&selection.raw)?;
        session_matches(
            &policy,
            &selection.raw,
            &issuer.issuer,
            &sha(&issuer.selection.raw),
            d,
        )?;
        let value = Self {
            issuer,
            selection,
            document: d.clone(),
        };
        value.check()?;
        Ok(value)
    }
    fn check(&self) -> Result<(), LabError> {
        self.issuer.check()?;
        self.selection.file.check()?;
        let wall = now()?;
        need(
            wall >= self.document.valid_from_unix_seconds
                && wall < self.document.valid_until_unix_seconds,
            "Fable session outside validity",
        )
    }
    pub(super) fn check_token(&self, token: &[u8]) -> Result<(), LabError> {
        // Recheck held source names and selected token immediately before send.
        self.selection.file.check()?;
        self.issuer.selection.file.check()?;
        for h in self.issuer.objects.values() {
            h.file.check()?;
        }
        let wall = now()?;
        need(
            wall >= self.document.valid_from_unix_seconds
                && wall < self.document.valid_until_unix_seconds
                && wall >= self.issuer.issuer.valid_from_unix_seconds
                && wall < self.issuer.issuer.valid_until_unix_seconds
                && sha(token) == self.issuer.credential_sha256,
            "Fable session send custody/credential changed",
        )
    }
    fn original(&self, doc: &a::ActivationDocument, initial: &[u8]) -> Result<Vec<u8>, LabError> {
        let paid::Selection::SessionProvider {
            initial_request_sha256,
            maximum_output_tokens,
            ..
        } = &self.document.selection
        else {
            unreachable!()
        };
        validate_session_initial(initial, initial_request_sha256, *maximum_output_tokens)?;
        need(
            initial.len() as u64 <= self.document.maximum_request_bytes,
            "Fable first request exceeds session",
        )?;
        let original = paid::qualification_original_bytes_v1(&SessionOriginal {
            schema_version: 1,
            profile: "qualified_direct_fable_session_original_v1".into(),
            issuer: Raw::new(&self.issuer.original()?),
            session: Raw::new(&self.selection.raw),
            session_stamp: Stamp::new(&self.selection)?,
            activation: doc.clone(),
            initial_request: Raw::new(initial),
        })?;
        self.check()?;
        Ok(original)
    }
}
fn retained_session(
    raw: &[u8],
    d: &paid::EnrollmentDocument,
) -> Result<(SessionOriginal, Original), LabError> {
    need(
        !raw.is_empty() && raw.len() as u64 <= lab_core::execution::MAX_OBJECT_BYTES,
        "Fable session original bound",
    )?;
    let o: SessionOriginal = serde_json::from_value(paid::decode_qualification_original_v1(raw)?)
        .map_err(|_| error("Fable session original schema"))?;
    need(
        o.schema_version == 1 && o.profile == "qualified_direct_fable_session_original_v1",
        "Fable session original profile",
    )?;
    let (origin, issuer, _) = retained(&o.issuer.bytes()?)?;
    let session_raw = o.session.bytes()?;
    let policy: SessionPolicy = parse(&session_raw)?;
    o.session_stamp.verify(&session_raw)?;
    session_matches(&policy, &session_raw, &issuer, &origin.policy.sha256, d)?;
    a::validate_document(&o.activation)?;
    let paid::Selection::SessionProvider {
        capability_id,
        initial_request_sha256,
        maximum_output_tokens,
        ..
    } = &d.selection
    else {
        return Err(error("Fable session selection absent"));
    };
    need(
        a::document_id(&o.activation)? == d.activation_id,
        "Fable session activation attribution changed",
    )?;
    let cap = o
        .activation
        .capabilities
        .iter()
        .find(|c| c.id() == capability_id)
        .ok_or_else(|| error("Fable issuer capability absent"))?;
    capability(
        &issuer,
        &origin.policy.sha256,
        &o.activation,
        cap,
        &provider_release::config_document(&origin.sender.bytes()?)?,
    )?;
    let initial = o.initial_request.bytes()?;
    validate_session_initial(&initial, initial_request_sha256, *maximum_output_tokens)?;
    need(
        initial.len() as u64 <= d.maximum_request_bytes,
        "Fable retained request ceiling differs",
    )?;
    Ok((o, origin))
}
// A successor enrollment can raise the ceiling for future requests while
// preserving the exact original request and its historical output limit.
fn validate_session_initial(raw: &[u8], digest: &str, ceiling: u32) -> Result<(), LabError> {
    let request = lab_core::decode_artifact_record_json_v1(raw)?;
    let tokens = request["max_tokens"].as_u64()
        .and_then(|value| u32::try_from(value).ok())
        .ok_or_else(|| error("Fable session initial output limit is invalid"))?;
    need(tokens > 0 && tokens <= ceiling, "Fable session initial output limit exceeds ceiling")?;
    forecast(raw, digest, tokens)?;
    Ok(())
}

pub(super) fn verify_session(raw: &[u8], d: &paid::EnrollmentDocument) -> Result<(), LabError> {
    retained_session(raw, d).map(|_| ())
}
pub(super) fn session_deadline(
    raw: &[u8],
    d: &paid::EnrollmentDocument,
) -> Result<Instant, LabError> {
    let (_, origin) = retained_session(raw, d)?;
    let wall = now()?;
    need(
        wall >= d.valid_from_unix_seconds && wall < d.valid_until_unix_seconds,
        "Fable session qualification expired",
    )?;
    let anchor = Instant::now();
    let left = origin
        .deadline_monotonic_ns
        .checked_sub(monotonic()?)
        .filter(|v| *v > 0 && *v <= 5_000_000_000)
        .ok_or_else(|| error("Fable issuer qualification expired"))?;
    anchor
        .checked_add(Duration::from_nanos(left))
        .ok_or_else(|| error("Fable session deadline overflow"))
}
pub(super) fn qualify(
    d: &paid::EnrollmentDocument,
    context: QualificationContext,
    sender: &provider_release::LoadedRelease,
) -> Result<crate::reserved_paid::QualifiedCostPolicy, LabError> {
    let paid::Selection::SessionProvider {
        capability_id,
        initial_request_sha256,
        ..
    } = &d.selection
    else {
        return Err(error("Fable session selection absent"));
    };
    let cap = context
        .active
        .document
        .capabilities
        .iter()
        .find(|c| c.id() == capability_id)
        .ok_or_else(|| error("Fable session capability absent"))?;
    let (hash, bytes, artifacts) = context
        .initial_request
        .ok_or_else(|| error("Fable actual initial context was not captured"))?;
    need(
        hash == *initial_request_sha256,
        "Fable captured initial context differs",
    )?;
    let initial = artifacts.read(&hash).map_err(storage)?;
    need(
        initial.len() as u64 == bytes && sha(&initial) == hash,
        "Fable initial context custody changed",
    )?;
    let issuer = InstalledIssuer::load(&context.active.document, cap, sender)?;
    let installed = InstalledSession::load(issuer, d)?;
    let original = installed.original(&context.active.document, &initial)?;
    session_deadline(&original, d)?;
    installed.check()?;
    let saved = context.archives.put(&original).map_err(storage)?;
    crate::reserved_paid::qualified_cost_policy(
        d,
        lab_core::remote::ObjectRef {
            sha256: saved.sha256,
            size_bytes: saved.bytes,
        },
    )
}
pub(super) fn start(
    issuer: InstalledIssuer,
    raw: &[u8],
    effect: &a::EffectBinding,
    owned: &OwnedRequest,
) -> Result<Arc<StartGuard>, LabError> {
    let observed = Instant::now();
    let d = owned
        .paid_session()
        .ok_or_else(|| error("Fable start has no original session enrollment"))?;
    let installed = InstalledSession::load(issuer, d)?;
    owned.verify_session(d, raw, effect)?;
    need(
        effect.reservation_nano_usd == d.maximum_reservation_nano_usd,
        "Fable session reservation changed",
    )?;
    let left = d
        .valid_until_unix_seconds
        .checked_sub(now()?)
        .filter(|n| *n >= u64::from(d.maximum_timeout_seconds) + 6)
        .ok_or_else(|| error("Fable session does not cover dispatch timeout"))?;
    let _ = left;
    let expires = observed + Duration::from_secs(5);
    need(
        Instant::now() < expires,
        "Fable session start expired during custody",
    )?;
    Ok(Arc::new(StartGuard {
        custody: StartCustody::Session(Box::new(installed)),
        expires,
    }))
}

#[cfg(test)]
pub(crate) fn generated_fixture(
    doc: &a::ActivationDocument,
    capability_id: &str,
    sender: &[u8],
    from: u64,
    until: u64,
    turns: u32,
) -> Result<(Vec<u8>, BTreeMap<String, Vec<u8>>, Vec<u8>), LabError> {
    let cap = doc
        .capabilities
        .iter()
        .find(|c| c.id() == capability_id)
        .ok_or_else(|| error("fixture provider cap absent"))?;
    let a::Capability::Provider {
        target_enrollment_sha256,
        adapter_release_sha256,
        account_reference,
        maximum_output_tokens,
        maximum_request_bytes,
        maximum_timeout_seconds,
        minimum_reservation_nano_usd,
        maximum_reservation_nano_usd,
        ..
    } = cap
    else {
        return Err(error("fixture provider cap differs"));
    };
    need(
        minimum_reservation_nano_usd == maximum_reservation_nano_usd,
        "fixture exact reservation required",
    )?;
    let (policy, mut objects, _) = super::tests::fixture(*maximum_output_tokens);
    objects.remove("request");
    let mut applicable: Applicability = parse(&objects["applicability"])?;
    applicable.valid_from_unix_seconds = from;
    applicable.valid_until_unix_seconds = until;
    objects.insert("applicability".into(), record(&applicable)?);
    let issuer = Issuer {
            window_owners: Vec::new(),
        schema_version: 1,
        profile: ISSUER_PROFILE.into(),
        generation: doc.target_generation.clone(),
        handoff_id: doc.handoff_id.clone(),
        budget_id: doc.budget_id.clone(),
        capability_id: capability_id.into(),
        target_enrollment_sha256: target_enrollment_sha256.clone(),
        sender_config_sha256: sha(sender),
        adapter_release_sha256: adapter_release_sha256.clone(),
        account_reference: account_reference.clone(),
        organization_id: policy.organization_id,
        workspace_id: policy.workspace_id,
        maximum_output_tokens: *maximum_output_tokens,
        maximum_request_bytes: *maximum_request_bytes,
        maximum_timeout_seconds: *maximum_timeout_seconds,
        reservation_nano_usd: *maximum_reservation_nano_usd,
        maximum_turns: turns,
        aggregate_reservation_nano_usd: Money::try_from(
            maximum_reservation_nano_usd
                .get()
                .checked_mul(i64::from(turns))
                .ok_or_else(|| error("fixture aggregate overflow"))?,
        )
        .map_err(storage)?,
        valid_from_unix_seconds: from,
        valid_until_unix_seconds: until,
        originals: objects.iter().map(|(n, b)| (n.clone(), sha(b))).collect(),
    };
    issuer_terms(&issuer, &objects)?;
    Ok((
        record(&issuer)?,
        objects,
        b"generated-token-not-a-real-key".to_vec(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn higher_successor_ceiling_preserves_the_original_request_identity() {
        let (policy, objects, _) = super::super::tests::fixture(512);
        let original = &objects["request"];
        validate_session_initial(original, &policy.request_sha256, 4096).unwrap();
        assert!(validate_session_initial(original, &policy.request_sha256, 511).is_err());
        assert!(validate_session_initial(original, &"a".repeat(64), 4096).is_err());
    }

    fn fixture() -> (
        Issuer,
        BTreeMap<String, Vec<u8>>,
        SessionPolicy,
        paid::EnrollmentDocument,
    ) {
        let (p, mut objects, mut d) = super::super::tests::fixture(512);
        objects.remove("request");
        let issuer = Issuer {
            window_owners: Vec::new(),
            schema_version: 1,
            profile: ISSUER_PROFILE.into(),
            generation: p.generation.clone(),
            handoff_id: p.handoff_id.clone(),
            budget_id: p.budget_id.clone(),
            capability_id: p.capability_id.clone(),
            target_enrollment_sha256: p.target_enrollment_sha256.clone(),
            sender_config_sha256: p.sender_config_sha256.clone(),
            adapter_release_sha256: p.adapter_release_sha256.clone(),
            account_reference: p.account_reference.clone(),
            organization_id: p.organization_id.clone(),
            workspace_id: p.workspace_id.clone(),
            maximum_output_tokens: p.maximum_output_tokens,
            maximum_request_bytes: 4 * 1024 * 1024,
            maximum_timeout_seconds: p.maximum_timeout_seconds,
            reservation_nano_usd: p.reservation_nano_usd,
            maximum_turns: 4,
            aggregate_reservation_nano_usd: Money::try_from(4 * p.reservation_nano_usd.get())
                .unwrap(),
            valid_from_unix_seconds: p.valid_from_unix_seconds,
            valid_until_unix_seconds: p.valid_until_unix_seconds,
            originals: objects.iter().map(|(n, b)| (n.clone(), sha(b))).collect(),
        };
        let issuer_hash = sha(&record(&issuer).unwrap());
        d.maximum_request_bytes = 4096;
        d.aggregate_reservation_nano_usd =
            Money::try_from(3 * p.reservation_nano_usd.get()).unwrap();
        d.selection = paid::Selection::SessionProvider {
            capability_id: p.capability_id,
            target_enrollment_sha256: p.target_enrollment_sha256,
            adapter_release_sha256: p.adapter_release_sha256,
            maximum_output_tokens: p.maximum_output_tokens,
            issuer_sha256: issuer_hash.clone(),
            issuer_aggregate_reservation_nano_usd: issuer.aggregate_reservation_nano_usd,
            investigator_id: "agent".into(),
            context_id: "context".into(),
            initial_request_sha256: p.request_sha256,
            maximum_turns: 3,
        };
        let mut template = serde_json::to_value(&d).unwrap();
        template
            .as_object_mut()
            .unwrap()
            .remove("cost_policy_sha256");
        let policy = SessionPolicy {
            schema_version: 1,
            profile: "fixed_direct_fable_session_policy_v1".into(),
            issuer_sha256: issuer_hash,
            enrollment_template: template,
        };
        d.cost_policy_sha256 = sha(&record(&policy).unwrap());
        (issuer, objects, policy, d)
    }
    #[test]
    fn bounded_window_roster_is_exact_even_for_self_consistent_templates() {
        let (mut issuer,_,mut session,mut d)=fixture();
        let make=|owner:&str,context:&str,opening:&str,wire:&str| WindowOwner{
            investigator_id:owner.into(),context_id:context.into(),initial_request_sha256:opening.into(),
            prepared_request_sha256:wire.into(),first_turn_index:2,maximum_calls:2};
        let paid::Selection::SessionProvider{investigator_id,context_id,initial_request_sha256,maximum_turns,issuer_sha256,issuer_aggregate_reservation_nano_usd,..}=&mut d.selection else {panic!("wrong fixture")};
        *maximum_turns=6;issuer.schema_version=2;issuer.profile="fixed_direct_fable_window_issuer_v2".into();
        issuer.maximum_turns=4;issuer.aggregate_reservation_nano_usd=Money::new(4*issuer.reservation_nano_usd.get()).unwrap();
        issuer.window_owners=vec![make(investigator_id,context_id,initial_request_sha256,&"a".repeat(64)),make("other","other-context",&"c".repeat(64),&"d".repeat(64))];
        validate_window(&issuer).unwrap();
        let hash=sha(&record(&issuer).unwrap());
        *issuer_sha256=hash.clone();*issuer_aggregate_reservation_nano_usd=issuer.aggregate_reservation_nano_usd;
        session.issuer_sha256=hash.clone();
        d.schema_version=2;d.profile=paid::FABLE_WINDOW.into();
        d.fable_window=Some(paid::FableWindow{first_turn_index:2,prepared_request_sha256:"a".repeat(64)});
        d.aggregate_reservation_nano_usd=Money::new(2*issuer.reservation_nano_usd.get()).unwrap();
        let check=|mut doc:paid::EnrollmentDocument,mut policy:SessionPolicy| {
            policy.enrollment_template=serde_json::to_value(&doc).unwrap();
            policy.enrollment_template.as_object_mut().unwrap().remove("cost_policy_sha256");
            let raw=record(&policy).unwrap();doc.cost_policy_sha256=sha(&raw);
            session_matches(&policy,&raw,&issuer,&hash,&doc)
        };
        let copy=|| parse::<SessionPolicy>(&record(&session).unwrap()).unwrap();
        check(d.clone(),copy()).unwrap();
        let mut wrong=d.clone();wrong.fable_window.as_mut().unwrap().prepared_request_sha256="e".repeat(64);
        assert!(check(wrong,copy()).is_err());
        let mut wrong=d.clone();if let paid::Selection::SessionProvider{investigator_id,..}=&mut wrong.selection{*investigator_id="other".into();}
        assert!(check(wrong,copy()).is_err());
        let mut wrong=d.clone();wrong.fable_window.as_mut().unwrap().first_turn_index+=1;
        assert!(check(wrong,copy()).is_err());
        issuer.window_owners[1].investigator_id=issuer.window_owners[0].investigator_id.clone();
        assert!(validate_window(&issuer).is_err());
    }

    #[test]
    fn static_issuer_has_no_future_request_and_session_is_an_exact_restriction() {
        let (issuer, objects, policy, d) = fixture();
        issuer_terms(&issuer, &objects).unwrap();
        let value = serde_json::to_value(&issuer).unwrap();
        assert!(value.get("request_sha256").is_none());
        assert!(!objects.contains_key("request"));
        session_matches(
            &policy,
            &record(&policy).unwrap(),
            &issuer,
            &sha(&record(&issuer).unwrap()),
            &d,
        )
        .unwrap();
        for fault in 0..6 {
            let mut d = d.clone();
            match fault {
                0 => d.activation_id = "f".repeat(64),
                1 => d.maximum_request_bytes = 4 * 1024 * 1024 + 1,
                2 => d.sender_config_sha256 = "f".repeat(64),
                3 => d.valid_until_unix_seconds += 1,
                4 => d.cost_policy_sha256 = sha(&record(&issuer).unwrap()),
                _ => {
                    if let paid::Selection::SessionProvider { issuer_sha256, .. } = &mut d.selection
                    {
                        *issuer_sha256 = "f".repeat(64)
                    }
                }
            }
            assert!(
                session_matches(
                    &policy,
                    &record(&policy).unwrap(),
                    &issuer,
                    &sha(&record(&issuer).unwrap()),
                    &d
                )
                .is_err(),
                "{fault}"
            );
        }
    }
    #[test]
    fn issuer_caps_and_account_originals_cannot_be_reselected_as_session_authority() {
        let (mut issuer, mut objects, _, _) = fixture();
        objects.insert("request".into(), b"future".to_vec());
        assert!(issuer_terms(&issuer, &objects).is_err());
        objects.remove("request");
        issuer.maximum_turns = 5;
        assert!(issuer_terms(&issuer, &objects).is_err());
        issuer.maximum_turns = 4;
        objects.insert("tariff".into(), b"substitution".to_vec());
        assert!(issuer_terms(&issuer, &objects).is_err());
    }
}
