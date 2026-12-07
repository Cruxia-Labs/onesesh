//! Private source-backed enrollment proof. Live collection authenticates fixed files
//! and the sender credential. Replay checks the exact retained originals at the
//! original time and never reads live files or the current wall clock.
use super::*;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde::Serialize;
use std::{
    collections::BTreeMap,
    path::PathBuf,
    sync::Arc,
    time::{Duration, Instant},
};
const PROFILE: &str = "qualified_openrouter_kimi_lifetime_enrollment_v1";
fn wall() -> Result<u64, LabError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(storage)
}
fn record<T: Serialize>(t: &T) -> Result<Vec<u8>, LabError> {
    lab_core::canonical_record_bytes(&serde_json::to_value(t).map_err(storage)?)
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    profile: String,
    enrollment_sha256: String,
    verified_at: u64,
    credential_sha256: String,
    issuer: String,
    selector: String,
    acquisition: String,
    response: String,
    session_policy: String,
    review: String,
    terms: String,
    account_evidence: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    workspace_observation: Option<String>,
    initial_request: String,
}
fn decode(raw: &str, limit: usize) -> Result<Vec<u8>, LabError> {
    need(
        !raw.is_empty() && raw.len() <= limit.div_ceil(3) * 4,
        "Kimi proof original size",
    )?;
    let bytes = STANDARD.decode(raw).map_err(storage)?;
    need(
        bytes.len() <= limit && STANDARD.encode(&bytes) == raw,
        "Kimi proof encoding",
    )?;
    Ok(bytes)
}
fn linked(raw: &str, digest: &str) -> Result<Vec<u8>, LabError> {
    let bytes = decode(raw, 65536)?;
    need(sha(&bytes) == digest, "Kimi retained source hash differs")?;
    Ok(bytes)
}
fn check_template(bytes: &[u8], d: &EnrollmentDocument) -> Result<(), LabError> {
    let mut template = serde_json::to_value(d).map_err(storage)?;
    template
        .as_object_mut()
        .ok_or_else(|| LabError::Invalid("Kimi template".into()))?
        .remove("cost_policy_sha256");
    need(
        record(&template)? == bytes && sha(bytes) == d.cost_policy_sha256,
        "Kimi root-selected session differs",
    )
}

struct Checked {
    end: u64,
    credential: String,
    workspace: String,
    serial: Option<SerialBalance>,
    requires_web_off: bool,
}
fn check(p: &Proof, d: &EnrollmentDocument, check_initial: bool) -> Result<Checked, LabError> {
    lab_core::reserved_paid::validate_document(d)?;
    let Selection::KimiSessionProviderV1 {
        issuer_sha256,
        issuer_aggregate_reservation_nano_usd,
        maximum_turns,
        initial_request_sha256,
        maximum_output_tokens,
        ..
    } = &d.selection
    else {
        return Err(LabError::Invalid("Kimi session proof required".into()));
    };
    need(
        (p.profile == PROFILE || p.profile == serial::PROOF || p.profile==serial::ORDERED_PROOF)
            && p.enrollment_sha256 == lab_core::reserved_paid::digest(d)?
            && p.verified_at >= d.valid_from_unix_seconds
            && p.verified_at < d.valid_until_unix_seconds,
        "Kimi proof time, profile or enrollment differs",
    )?;
    let issuer: Issuer =
        serde_json::from_slice(&linked(&p.issuer, issuer_sha256)?).map_err(storage)?;
    need(
        (issuer.profile == "fixed_openrouter_kimi_key_issuer_v1" || issuer.serial())
            && (p.profile == serial::PROOF || p.profile==serial::ORDERED_PROOF) == issuer.serial()
            && issuer.account_reference == d.account_reference
            && issuer.sender_config_sha256 == d.sender_config_sha256
            && issuer.aggregate_reservation_nano_usd == *issuer_aggregate_reservation_nano_usd,
        "Kimi issuer terms differ",
    )?;
    let selector: Current = serde_json::from_slice(&decode(&p.selector, 4096)?).map_err(storage)?;
    let acquisition: Acquisition =
        serde_json::from_slice(&linked(&p.acquisition, &selector.acquisition_sha256)?)
            .map_err(storage)?;
    let body = linked(&p.response, &selector.response_sha256)?;
    let contract = issuer.contract()?;
    linked(&p.terms, &contract.contract_sha256)?;
    let review_raw = linked(&p.review, &contract.review_sha256)?;
    check_template(&linked(&p.session_policy, &d.cost_policy_sha256)?, d)?;
    lab_core::validate_digest(&p.credential_sha256)?;
    let horizon = d
        .valid_until_unix_seconds
        .checked_add(u64::from(d.maximum_timeout_seconds))
        .ok_or_else(|| LabError::Invalid("Kimi horizon overflow".into()))?;
    let window = Window {
        observed_at_unix_seconds: 0,
        starts_at_unix_seconds: i64::try_from(p.verified_at).map_err(storage)?,
        cost_horizon_unix_seconds: i64::try_from(horizon).map_err(storage)?,
        per_call: d.maximum_reservation_nano_usd,
        calls: *maximum_turns,
    };
    let (capacity, no_reset, metering) = key_observation(
        &issuer,
        &selector,
        &acquisition,
        &body,
        &p.credential_sha256,
        p.verified_at,
        window,
    )?;
    need(
        capacity.remaining_nano_usd > Money::ZERO,
        "Kimi key exhausted",
    )?;
    let mut requires_web_off = false;
    let serial = if issuer.serial() {
        let review: serial::Review = serde_json::from_slice(&review_raw).map_err(storage)?;
        requires_web_off = review.requires_web_off();
        let account = linked(&p.account_evidence, &review.account_evidence_sha256)?;
        let observation = p
            .workspace_observation
            .as_deref()
            .ok_or_else(|| LabError::Invalid("serial workspace observation missing".into()))?;
        linked(observation, &serial::observation_digest(&account)?)?;
        let mut live_window = window;
        live_window.observed_at_unix_seconds =
            i64::try_from(acquisition.started_unix_seconds).map_err(storage)?;
        serial::verify(
            contract,
            &review,
            &account,
            &issuer,
            &p.credential_sha256,
            &capacity,
            no_reset,
            live_window,
        )?;
        need((p.profile==serial::ORDERED_PROOF)==acquisition.ledger_before_request.is_some(),"Kimi acquisition/profile order differs")?;
        if let Some(anchor)=&acquisition.ledger_before_request {
            anchor.validate()?;
            need(anchor.generation==d.generation,"Kimi acquisition generation differs from enrollment")?;
        }
        Some(SerialBalance {
            anchor:acquisition.ledger_before_request.clone(),
            account: issuer.account_reference.clone(),
            used: capacity.key_limit_nano_usd.get() - capacity.remaining_nano_usd.get(),
        })
    } else {
        need(
            p.workspace_observation.is_none(),
            "historical profile cannot include serial policy material",
        )?;
        let review: LifetimeReview = serde_json::from_slice(&review_raw).map_err(storage)?;
        linked(&p.account_evidence, &review.account_evidence_sha256)?;
        require_metering_scope(
            metering,
            Some(&review),
            acquisition.started_unix_seconds,
            horizon,
        )?;
        lifetime_bound(
            contract,
            &review,
            &issuer.workspace_id,
            &p.credential_sha256,
            p.verified_at,
            horizon,
            no_reset,
            &capacity,
            window.per_call,
        )?;
        None
    };
    if check_initial {
        let wire = decode(&p.initial_request, d.maximum_request_bytes as usize)?;
        if requires_web_off { lab_context::kimi_capped::profiled_session_tokens(&wire, true).map_err(storage)?; }
        let tokens = crate::provider::kimi_session_opening_terms(&wire, d.maximum_reservation_nano_usd)?;
        need(
            sha(&wire) == *initial_request_sha256 && tokens <= *maximum_output_tokens,
            "Kimi original request differs",
        )?;
    }
    Ok(Checked {
        end: d
            .valid_until_unix_seconds
            .min(acquisition.started_unix_seconds.saturating_add(300)),
        credential: p.credential_sha256.clone(),
        workspace: issuer.workspace_id,
        serial,
        requires_web_off,
    })
}
// The fingerprints are local to this verification and are never projected or logged.
pub(crate) fn same_serial_account(
    prior: (&[u8], &EnrollmentDocument), next: (&[u8], &EnrollmentDocument),
) -> Result<(), LabError> {
    fn identity(raw: &[u8], document: &EnrollmentDocument) -> Result<(String, String), LabError> {
        let (checked, _) = verified(raw, document)?;
        need(checked.requires_web_off && checked.serial.as_ref().is_some_and(|s| s.anchor.is_some()),
             "warm enrollment requires ordered web-off account evidence")?;
        Ok((checked.workspace, checked.credential))
    }
    need(identity(prior.0, prior.1)? == identity(next.0, next.1)?,
         "warm Kimi key or workspace changed")
}

pub(crate) fn verify_original(raw: &[u8], d: &EnrollmentDocument) -> Result<(), LabError> {
    let _ = verified(raw, d)?;
    Ok(())
}
fn verified(raw: &[u8], d: &EnrollmentDocument) -> Result<(Checked, u64), LabError> {
    need(
        raw.len() as u64 <= lab_core::execution::MAX_OBJECT_BYTES,
        "Kimi proof exceeds archive bound",
    )?;
    let p: Proof = serde_json::from_value(lab_core::reserved_paid::decode_qualification_original_v1(raw)?).map_err(storage)?;
    need(lab_core::reserved_paid::qualification_original_bytes_v1(&p)? == raw, "Kimi noncanonical enrollment proof")?;
    Ok((check(&p, d, true)?, p.verified_at))
}
fn deadline(check: &Checked, observed: u64) -> Result<Instant, LabError> {
    let base = Instant::now();
    let now = wall()?;
    need(
        observed <= now && now.saturating_add(1) < check.end,
        "Kimi account proof expired or future dated",
    )?;
    // Wall clock samples are whole seconds. Subtract a second to avoid rounding a
    // deadline outward. Rechecking sources at send remains necessary.
    Ok(base + Duration::from_secs(check.end - now - 1))
}
pub(crate) fn live_deadline(raw: &[u8], d: &EnrollmentDocument) -> Result<Instant, LabError> {
    let (c, at) = verified(raw, d)?;
    deadline(&c, at)
}

fn gather(
    d: &EnrollmentDocument,
    sender: &LoadedRelease,
    initial: &[u8],
) -> Result<(Proof, BTreeMap<PathBuf, String>), LabError> {
    let obs = observe_capacity(d, sender)?;
    need(
        obs["lifetime_total_bound_verified"] == true || obs["serial_prescreen_verified"] == true,
        "Kimi account observation does not qualify total cost",
    )?;
    let get = |key: &str| {
        obs[key]
            .as_str()
            .ok_or_else(|| LabError::Invalid("Kimi observation field missing".into()))
    };
    let mut paths = BTreeMap::new();
    let mut read = |path: PathBuf, digest: &str| -> Result<Vec<u8>, LabError> {
        let bytes = load(&path, digest)?;
        paths.insert(path, digest.to_owned());
        Ok(bytes)
    };
    let by_hash = |hash: &str| Path::new(ROOT).join(format!("{hash}.json"));
    let raw = read(PathBuf::from(ISSUER), get("issuer_sha256")?)?;
    let i: Issuer = serde_json::from_slice(&raw).map_err(storage)?;
    let contract = i.contract()?;
    let review = read(PathBuf::from(i.review_path()), &contract.review_sha256)?;
    let account_sha = if i.serial() {
        serde_json::from_slice::<serial::Review>(&review)
            .map_err(storage)?
            .account_evidence_sha256
    } else {
        serde_json::from_slice::<LifetimeReview>(&review)
            .map_err(storage)?
            .account_evidence_sha256
    };
    let selector = read(
        Path::new(ROOT).join("current-key.json"),
        get("current_selector_sha256")?,
    )?;
    let acquisition = read(
        by_hash(get("acquisition_sha256")?),
        get("acquisition_sha256")?,
    )?;
    let actual_credential = crate::fable_policy::token_digest(Path::new(
        &sender.config().credentials[ROUTE].credential_file,
    ))?;
    let account = read(by_hash(&account_sha), &account_sha)?;
    let workspace_observation = if i.serial() {
        let digest = serial::observation_digest(&account)?;
        Some(STANDARD.encode(read(by_hash(&digest), &digest)?))
    } else {
        None
    };
    let p = Proof {
        workspace_observation,
        profile: (if i.serial() { serial::ORDERED_PROOF } else { PROFILE }).into(),
        enrollment_sha256: lab_core::reserved_paid::digest(d)?,
        verified_at: wall()?,
        credential_sha256: actual_credential,
        issuer: STANDARD.encode(raw),
        selector: STANDARD.encode(selector),
        acquisition: STANDARD.encode(acquisition),
        response: STANDARD.encode(read(
            by_hash(get("response_sha256")?),
            get("response_sha256")?,
        )?),
        session_policy: STANDARD
            .encode(read(by_hash(&d.cost_policy_sha256), &d.cost_policy_sha256)?),
        review: STANDARD.encode(review),
        terms: STANDARD.encode(read(
            by_hash(&contract.contract_sha256),
            &contract.contract_sha256,
        )?),
        account_evidence: STANDARD.encode(account),
        initial_request: STANDARD.encode(initial),
    };
    for (path, digest) in &paths {
        load(path, digest)?;
    }
    Ok((p, paths))
}
pub(crate) fn qualify(
    d: &EnrollmentDocument,
    sender: &LoadedRelease,
    initial: &[u8],
    archives: &lab_artifacts::ArchiveStore,
) -> Result<crate::reserved_paid::QualifiedCostPolicy, LabError> {
    let (p, _) = gather(d, sender, initial)?;
    let raw = lab_core::reserved_paid::qualification_original_bytes_v1(&p)?;
    live_deadline(&raw, d)?;
    let saved = archives.put(&raw).map_err(storage)?;
    crate::reserved_paid::qualified_cost_policy(
        d,
        lab_core::remote::ObjectRef {
            sha256: saved.sha256,
            size_bytes: saved.bytes,
        },
    )
}

#[derive(Clone)]
pub(crate) struct SerialBalance {
    pub(crate) anchor: Option<serial::LedgerAnchor>,
    pub(crate) account: String,
    pub(crate) used: i64,
}
pub struct StartGuard {
    pub(crate) serial: Option<SerialBalance>,
    end: Instant,
    credential: String,
    paths: BTreeMap<PathBuf, String>,
    from: u64,
    until: u64,
}
impl StartGuard {
    pub(crate) fn expires(&self) -> Instant {
        self.end
    }
    pub fn check_token(&self, token: &[u8]) -> Result<(), LabError> {
        for (path, digest) in &self.paths {
            load(path, digest)?;
        }
        let now = wall()?;
        need(
            sha(token) == self.credential
                && Instant::now() < self.end
                && self.from <= now
                && now < self.until,
            "Kimi send credential, issuer custody or time changed",
        )
    }
}
pub(crate) fn start_guard(
    d: &EnrollmentDocument,
    sender: &LoadedRelease,
    request: &[u8],
) -> Result<Arc<StartGuard>, LabError> {
    let Selection::KimiSessionProviderV1 {
        maximum_output_tokens,
        ..
    } = &d.selection
    else {
        return Err(LabError::Invalid("Kimi owned session required".into()));
    };
    need(
        request.len() as u64 <= d.maximum_request_bytes
            && crate::provider::capped_kimi_session_terms(request, d.maximum_reservation_nano_usd)?
                <= *maximum_output_tokens,
        "Kimi turn exceeds its bounded terms",
    )?;
    let (p, paths) = gather(d, sender, &[])?;
    let c = check(&p, d, false)?;
    if c.requires_web_off { lab_context::kimi_capped::profiled_session_tokens(request, true).map_err(storage)?; }
    let end = deadline(&c, p.verified_at)?;
    Ok(Arc::new(StartGuard {
        end,
        credential: c.credential,
        serial: c.serial,
        paths,
        from: p.verified_at,
        until: c.end,
    }))
}

#[cfg(test)]
mod qualification_tests {
    use super::*;
    include!("kimi_paid_proof_codec_tests.rs");
    fn fixture() -> (Proof, EnrollmentDocument) {
        fixture_with_upstream(
            true,
            None,
            "workspace_has_no_applicable_upstream_credential",
        )
    }
    fn fixture_with_upstream(
        metered: bool,
        absence: Option<Value>,
        upstream: &str,
    ) -> (Proof, EnrollmentDocument) {
        let iso = 1_790_000_100u64;
        let token = sha(b"generated-credential");
        let account = b"generated independent workspace record";
        let terms = b"generated provider contract for this fixture only";
        let mut reviewed = json!({"profile":"independently_reviewed_openrouter_absolute_lifetime_limit_v1","terms_sha256":sha(terms),
           "account_evidence_sha256":sha(account),"reviewer_reference":"independent-fixture","workspace_id":"ws","credential_sha256":token,
           "key_face_nano_usd":5_000_000_000i64,"valid_from_unix_seconds":iso-200,"valid_until_unix_seconds":iso+5000,
           "dedicated_key":true,"no_reset_or_limit_increase":true,"enforcement_includes_concurrent_and_delayed_charges":true,
           "all_fees_and_adjustments_covered":true,"upstream_billing":upstream});
        if let Some(scope) = absence {
            reviewed["upstream_absence"] = scope;
        }
        let review = record(&reviewed).unwrap();
        let conf = sha(b"generated-sender");
        let issuer=record(&json!({"aggregate_reservation_nano_usd":20_000_000_000i64,"profile":"fixed_openrouter_kimi_key_issuer_v1","account_reference":"account",
           "workspace_id":"ws","sender_config_sha256":conf,"lifetime_contract":{"contract_sha256":sha(terms),"review_sha256":sha(&review)}})).unwrap();
        let response=br#"{"data":{"limit":5,"limit_remaining":4.91,"workspace_id":"ws","limit_reset":null,"expires_at":null,"include_byok_in_limit":true,"is_management_key":false,"is_provisioning_key":false}}"#;
        let unmetered = std::str::from_utf8(response)
            .unwrap()
            .replace("in_limit\":true", "in_limit\":false");
        let response: &[u8] = if metered {
            response
        } else {
            unmetered.as_bytes()
        };
        let acq=record(&json!({"profile":"openrouter_key_acquisition_v1","endpoint":"https://openrouter.ai/api/v1/key","status":200,
            "credential_sha256":token,"response_sha256":sha(response),"collector_sha256":COLLECTOR_SHA,"started_unix_seconds":iso-10,"finished_unix_seconds":iso-8})).unwrap();
        let selector =
            record(&json!({"acquisition_sha256":sha(&acq),"response_sha256":sha(response)}))
                .unwrap();
        let req=br#"{"messages":[{"role":"user","content":"forecast"}],"model":"moonshotai/kimi-k3","provider":{"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny","max_price":{"prompt":0.5,"completion":22}},"max_tokens":4096,"stream":false}"#;
        let mut value = json!({"schema_version":1,"profile":lab_core::reserved_paid::PROFILE,"generation":"generation","handoff_id":"handoff","activation_id":"activation","activation_current_version":1,
          "budget_id":"budget","released_authority_nano_usd":30_000_000_000i64,"retained_spent_floor_nano_usd":"0","retained_hold_floor_nano_usd":"0",
          "exposure_mapping_sha256":sha(b"exposure"),"source_inventory_sha256":sha(b"inventory"),"account_reference":"account","workspace_id":null,"sender_config_sha256":conf,
          "selection":{"kind":"kimi_session_provider_v1","capability_id":"cap-a","target_enrollment_sha256":sha(b"target"),"adapter_release_sha256":sha(b"adapter"),
          "maximum_output_tokens":4096,"issuer_sha256":sha(&issuer),"issuer_aggregate_reservation_nano_usd":20_000_000_000i64,"investigator_id":"scientist",
          "context_id":"context","initial_request_sha256":sha(req),"maximum_turns":4},"maximum_reservation_nano_usd":5_000_000_000i64,"aggregate_reservation_nano_usd":20_000_000_000i64,
          "maximum_timeout_seconds":60,"maximum_request_bytes":4096,"maximum_response_bytes":null,"valid_from_unix_seconds":iso-60,"valid_until_unix_seconds":iso+3600});
        let template = record(&value).unwrap();
        value["cost_policy_sha256"] = json!(sha(&template));
        let d: EnrollmentDocument = serde_json::from_value(value).unwrap();
        let p = Proof {
            profile: PROFILE.into(),
            enrollment_sha256: lab_core::reserved_paid::digest(&d).unwrap(),
            verified_at: iso,
            credential_sha256: token,
            issuer: STANDARD.encode(issuer),
            selector: STANDARD.encode(selector),
            acquisition: STANDARD.encode(acq),
            response: STANDARD.encode(response),
            session_policy: STANDARD.encode(template),
            review: STANDARD.encode(review),
            terms: STANDARD.encode(terms),
            account_evidence: STANDARD.encode(account),
            workspace_observation: None,
            initial_request: STANDARD.encode(req),
        };
        (p, d)
    }
    #[test]
    fn unmetered_key_requires_specific_full_horizon_independent_absence() {
        let mode = "workspace_has_no_applicable_upstream_credential";
        let scope = json!({"basis":"exclusive_change_control_excludes_applicable_upstream_credentials",
            "route":ROUTE,"account_evidence_sha256":sha(b"generated independent workspace record"),
            "valid_from_unix_seconds":1_790_000_000,"valid_until_unix_seconds":1_790_005_100});
        let replay = |s, m| {
            let (p, d) = fixture_with_upstream(false, s, m);
            verify_original(&record(&p).unwrap(), &d)
        };
        assert!(replay(Some(scope.clone()), mode).is_ok());
        assert!(replay(None, mode).is_err());
        assert!(replay(
            Some(scope.clone()),
            "actual_upstream_invoices_included_in_absolute_key_limit"
        )
        .is_err());
        for (field, wrong) in [
            ("route", json!("other")),
            ("basis", json!("snapshot_only")),
            ("account_evidence_sha256", json!(sha(b"unrelated"))),
            ("valid_from_unix_seconds", json!(1_790_000_095)),
            ("valid_until_unix_seconds", json!(1_790_000_101)),
        ] {
            let mut modified = scope.clone();
            modified[field] = wrong;
            assert!(replay(Some(modified), mode).is_err(), "{field}");
        }
        let (mut p, d) = fixture_with_upstream(false, Some(scope), mode);
        p.account_evidence = STANDARD.encode(b"substituted");
        assert!(verify_original(&record(&p).unwrap(), &d).is_err());
    }
    fn serial_fixture(change: impl FnOnce(&mut Value)) -> (Proof, EnrollmentDocument) {
        serial_fixture_profile(false, false, change)
    }
    fn serial_fixture_profile(review_web_off: bool, wire_web_off: bool, change: impl FnOnce(&mut Value)) -> (Proof, EnrollmentDocument) {
        let (mut p, mut d) = fixture_with_upstream(
            false,
            None,
            "workspace_has_no_applicable_upstream_credential",
        );
        let observation = b"generated independent account console export";
        let mut account = json!({"profile":"openrouter_exclusive_serial_workspace_v1","account_reference":"account",
            "workspace_id":"ws","credential_sha256":p.credential_sha256,"route":ROUTE,"key_face_nano_usd":5000000000i64,
            "valid_from_unix_seconds":1790000000,"valid_until_unix_seconds":1790005100,
            "exclusive_sender_and_settings_custody":true,"upstream_coverage":"no_applicable_workspace_or_shared_inferencenet_credential",
            "paid_default_plugins_disabled":true,"no_uncovered_request_cache_tool_or_reasoning_fees":true,"independent_account_observation_sha256":sha(observation)});
        if review_web_off {
            account["profile"] = json!("openrouter_serial_web_override_workspace_v2");
            account.as_object_mut().unwrap().remove("paid_default_plugins_disabled");
            account["other_paid_plugins_inapplicable_and_web_override_permitted"] = json!(true);
        }
        if wire_web_off {
            let mut wire: Value = serde_json::from_slice(&STANDARD.decode(&p.initial_request).unwrap()).unwrap();
            wire["plugins"] = json!([{"id":"web","enabled":false}]);
            let wire = serde_json::to_vec(&wire).unwrap();
            let Selection::KimiSessionProviderV1 { initial_request_sha256, .. } = &mut d.selection else { unreachable!() };
            *initial_request_sha256 = sha(&wire);
            p.initial_request = STANDARD.encode(wire);
        }
        change(&mut account);
        let account = record(&account).unwrap();
        let mut issuer: Value =
            serde_json::from_slice(&STANDARD.decode(&p.issuer).unwrap()).unwrap();
        let mut contract = issuer
            .as_object_mut()
            .unwrap()
            .remove("lifetime_contract")
            .unwrap();
        let review_profile = if review_web_off { "independent_openrouter_serial_web_off_review_v2" } else { "independent_openrouter_serial_prescreen_review_v1" };
        let review=record(&json!({"profile":review_profile,
            "account_evidence_sha256":sha(&account),"terms_sha256":contract["contract_sha256"],"reviewer_reference":"independent",
            "valid_from_unix_seconds":1790000000,"valid_until_unix_seconds":1790005100,
            "exact_request_prescreen_covers_metered_charge":true,"invoice_adjustments_remain_separate":true})).unwrap();
        contract["review_sha256"] = json!(sha(&review));
        issuer["serial_prescreen"] = contract;
        issuer["profile"] = json!(serial::PROFILE);
        let issuer = record(&issuer).unwrap();
        let Selection::KimiSessionProviderV1 { issuer_sha256, .. } = &mut d.selection else {
            unreachable!()
        };
        *issuer_sha256 = sha(&issuer);
        let mut template = serde_json::to_value(&d).unwrap();
        template
            .as_object_mut()
            .unwrap()
            .remove("cost_policy_sha256");
        let template = record(&template).unwrap();
        d.cost_policy_sha256 = sha(&template);
        p.session_policy = STANDARD.encode(template);
        p.profile = serial::PROOF.into();
        p.enrollment_sha256 = lab_core::reserved_paid::digest(&d).unwrap();
        p.issuer = STANDARD.encode(issuer);
        p.review = STANDARD.encode(review);
        p.account_evidence = STANDARD.encode(account);
        p.workspace_observation = Some(STANDARD.encode(observation));
        (p, d)
    }
    #[test]
    fn kimi_request_override_review_requires_opt_out_in_the_bound_opening() {
        let (p, d) = serial_fixture_profile(true, true, |_| {});
        assert!(check(&p, &d, true).unwrap().requires_web_off);
        let (p, d) = serial_fixture_profile(true, false, |_| {});
        assert!(check(&p, &d, true).is_err());
        let (p, d) = serial_fixture_profile(true, true, |a| a["other_paid_plugins_inapplicable_and_web_override_permitted"] = json!(false));
        assert!(check(&p, &d, true).is_err());
    }

    #[test]
    fn serial_kimi_replays_its_distinct_single_request_evidence() {
        let (mut p, d) = serial_fixture(|_| {});
        let c = check(&p, &d, true).unwrap().serial.unwrap();
        assert_eq!(c.account, "account");
        assert_eq!(c.used, 90_000_000);
        p.workspace_observation = Some(STANDARD.encode(b"substituted"));
        assert!(check(&p, &d, true).is_err());
        let (mut p, d) = serial_fixture(|_| {});
        p.profile = PROFILE.into();
        assert!(check(&p, &d, true).is_err());
        for (field, bad) in [
            ("workspace_id", json!("other")),
            ("credential_sha256", json!(sha(b"other"))),
            ("account_reference", json!("another")),
            ("route", json!("other")),
            ("key_face_nano_usd", json!(100)),
            ("valid_until_unix_seconds", json!(1790000111)),
            ("exclusive_sender_and_settings_custody", json!(false)),
            ("upstream_coverage", json!("workspace_only")),
            ("paid_default_plugins_disabled", json!(false)),
            (
                "no_uncovered_request_cache_tool_or_reasoning_fees",
                json!(false),
            ),
        ] {
            let (p, d) = serial_fixture(|a| a[field] = bad);
            assert!(check(&p, &d, true).is_err(), "{field}");
        }
    }
    #[test]
    fn ordered_kimi_proof_pins_collector_and_enrollment_generation() {
        let (mut p,d)=serial_fixture(|_|{});
        let mut acq:Value=serde_json::from_slice(&STANDARD.decode(&p.acquisition).unwrap()).unwrap();
        let mut selector:Value=serde_json::from_slice(&STANDARD.decode(&p.selector).unwrap()).unwrap();
        let update=|p:&mut Proof,selector:&mut Value,acquisition:&Value| {
            let raw=record(acquisition).unwrap();selector["acquisition_sha256"]=json!(sha(&raw));
            p.acquisition=STANDARD.encode(raw);p.selector=STANDARD.encode(record(selector).unwrap());
        };
        p.profile=serial::ORDERED_PROOF.into();assert!(check(&p,&d,true).is_err());
        acq["profile"]=json!("openrouter_key_acquisition_v2");acq["collector_sha256"]=json!(ANCHORED_COLLECTOR_SHA);
        acq["ledger_before_request"]=json!({"generation":d.generation,"sequence":1,"head":sha(b"head")});
        update(&mut p,&mut selector,&acq);
        assert_eq!(check(&p,&d,true).unwrap().serial.unwrap().anchor.unwrap().sequence,1);
        acq["ledger_before_request"]["generation"]=json!("other");
        update(&mut p,&mut selector,&acq);assert!(check(&p,&d,true).is_err());
        acq["ledger_before_request"]["generation"]=json!(d.generation);acq["collector_sha256"]=json!(COLLECTOR_SHA);
        update(&mut p,&mut selector,&acq);assert!(check(&p,&d,true).is_err());
    }
    #[test]
    fn historical_replay_survives_expiry_but_live_does_not() {
        let (p, d) = fixture();
        let raw = record(&p).unwrap();
        verify_original(&raw, &d).unwrap();
        assert!(live_deadline(&raw, &d).is_err());
    }
    #[test]
    fn partial_or_conflicting_originals_do_not_issue() {
        let (mut p, d) = fixture();
        p.account_evidence = STANDARD.encode(b"other workspace");
        assert!(verify_original(&record(&p).unwrap(), &d).is_err());
        let (mut p, d) = fixture();
        p.terms.clear();
        assert!(verify_original(&record(&p).unwrap(), &d).is_err());
        let (mut p, d) = fixture();
        p.verified_at += 1000;
        assert!(verify_original(&record(&p).unwrap(), &d).is_err());
        let (mut p, mut d) = fixture();
        d.budget_id = "other".into();
        p.enrollment_sha256 = lab_core::reserved_paid::digest(&d).unwrap();
        assert!(verify_original(&record(&p).unwrap(), &d).is_err());
    }
}
