//! Current named-session admission for the explicit owned Provider selection.
//! Historical effect parsing deliberately does not call this mutable-state gate.
use super::*;

struct Owner<'a> {
    investigator_id: &'a str,
    context_id: &'a str,
    initial_request_sha256: &'a str,
    maximum_turns: u32,
}

fn owner(selection: &Selection) -> Option<Owner<'_>> {
    let (Selection::OwnedProvider { investigator_id, context_id, initial_request_sha256, maximum_turns, .. }
        | Selection::SessionProvider { investigator_id, context_id, initial_request_sha256, maximum_turns, .. }
        | Selection::KimiSessionProviderV1 { investigator_id, context_id, initial_request_sha256, maximum_turns, .. }) = selection
    else { return None };
    Some(Owner { investigator_id, context_id, initial_request_sha256, maximum_turns: *maximum_turns })
}

fn issuer(selection: &Selection) -> Option<(&str, Money)> {
    let (Selection::SessionProvider { issuer_sha256, issuer_aggregate_reservation_nano_usd, .. }
        | Selection::KimiSessionProviderV1 { issuer_sha256, issuer_aggregate_reservation_nano_usd, .. }) = selection
    else { return None };
    Some((issuer_sha256, *issuer_aggregate_reservation_nano_usd))
}

pub(super) fn validate(selection: &Selection) -> Result<(), LabError> {
    if let Some(scope) = owner(selection) {
        validate_id(scope.investigator_id)?;
        validate_id(scope.context_id)?;
        validate_digest(scope.initial_request_sha256)?;
        if !(2..=crate::investigator::MAX_ALLOWANCE).contains(&scope.maximum_turns) {
            return Err(invalid("owned Provider turn bound"));
        }
    }
    if let Some((hash, _)) = issuer(selection) { validate_digest(hash)?; }
    Ok(())
}

pub(super) fn check(
    selection: &Selection,
    reader: &impl StateReader,
    investigation: &str,
    request: &str,
    new_execution: bool,
) -> Result<(), LabError> {
    let Some(Owner { investigator_id, context_id, initial_request_sha256, maximum_turns }) = owner(selection)
    else { return Ok(()) };
    validate(selection)?;
    let (_, session) = crate::investigator::session(reader, investigator_id)?;
    let (context_entity, context) = crate::investigator::retained_context(reader, context_id)?;
    crate::investigator::session_context(&session, &context_entity, &context)?;
    let kimi = matches!(selection, Selection::KimiSessionProviderV1 { .. });
    let route = if kimi { "openrouter_inferencenet" } else { "anthropic_direct" };
    let (model, format) = crate::investigator::route_identity(route)?;
    if session.context_id != context_id
        || session.context_version != context_entity.version
        || session.investigation_id != investigation
        || context.policy.investigation_id != investigation
        || context.request_sha256 != initial_request_sha256
        || session.route != route
        || session.model != model
        || session.continuation_format != format
        || (kimi && !context.policy.request_profile.is_some_and(|p| p.is_kimi_session()))
        || (kimi && new_execution && (session.consumed_responses >= session.allowance
            || (request == initial_request_sha256 && session.response_state.is_some())
            || (request != initial_request_sha256
                && session.response_state != Some(crate::investigator::ProviderResponseState::ResponseCollected))))
        || session.allowance > maximum_turns
        || session.consumed_responses >= maximum_turns
        || (new_execution && session.pending_request.is_some())
    {
        return Err(conflict(
            "paid request differs from selected investigator/context",
        ));
    }
    if request == initial_request_sha256 {
        if session.request_turn_index != 0
            || session.consumed_responses != 0
            || session.request_sha256 != request
            || session.prepared_turn_id.is_some()
        {
            return Err(conflict("paid initial request is no longer current"));
        }
    } else {
        let turn =
            crate::investigator_tools::private_request_source(reader, investigation, request)?;
        if turn.investigator_id != investigator_id
            || turn.turn_index != session.consumed_responses
            || turn.turn_index >= maximum_turns
            || (new_execution
                && session.prepared_turn_id.as_deref() != Some(&turn.prepared_turn_id))
            || (!new_execution
                && (session.request_sha256 != request
                    || session.request_turn_index != turn.turn_index
                    || session.pending_request.is_none()))
        {
            return Err(conflict(
                "paid continuation is not the selected current owned turn",
            ));
        }
    }
    Ok(())
}

pub(super) fn window_owner_claim(c: &Envelope, r: &impl StateReader, d: &EnrollmentDocument, enrollment_id: &str) -> Result<Option<Entity>,LabError> {
    if d.fable_window.is_none() {return Ok(None);}
    let who=owner(&d.selection).ok_or_else(||invalid("Fable window owner missing"))?;
    let source=json!({"investigator_id":who.investigator_id,"context_id":who.context_id});
    let id=digest(&source)?;
    let k=key("reserved_paid_fable_window_owner",&id);
    require_precondition(c,&k)?;
    if c.preconditions.get(&k)!=Some(&0) || read(r,&k)?.is_some() {
        return Err(conflict("this investigator already has an immutable paid renewal"));
    }
    Ok(Some(created("reserved_paid_fable_window_owner",&id,json!({"schema_version":1,"owner":source,"enrollment_id":enrollment_id}))))
}

/// The original absolute turn bound and the incremental paid window both apply.
pub(super) fn check_document(d: &EnrollmentDocument, reader: &impl StateReader, investigation: &str, request: &str, new_execution: bool) -> Result<(), LabError> {
    check(&d.selection,reader,investigation,request,new_execution)?;
    kimi_window::request(reader,d,investigation,request,new_execution)?;
    if let Some(window) = &d.fable_window {
        let owner=owner(&d.selection).ok_or_else(|| invalid("missing Fable window owner"))?;
        let (_,session)=crate::investigator::session(reader,owner.investigator_id)?;
        let offset = d.fable_window_offset(session.consumed_responses, request)?;
        if session.consumed_responses >= session.allowance || request == owner.initial_request_sha256
            || (new_execution && session.response_state!=Some(crate::investigator::ProviderResponseState::ResponseCollected)) {
            return Err(conflict("outside the owned Fable continuation window"));
        }
        // A later request must actually descend from a completed request in this
        // same paid window. Another collection cannot stand in for its delivery.
        if let Some(n) = offset.filter(|n| *n>0) {
            let turn=crate::investigator_tools::private_request_source(reader,investigation,request)?;
            let source = turn.source_collection_id.as_str();
            let (_, collection)=crate::provider::collection(reader,source)?;
            let b=&collection.binding;
            let (_, exec)=ex::execution(reader,&b.execution_id)?;
            let scope=scope_binding(reader,&exec.scope_id)?.ok_or_else(||conflict("previous request was not in this paid window"))?;
            if !collection.payload_complete || b.outcome!=crate::provider::ProviderOutcome::Completed
                || b.investigator_id!=owner.investigator_id || b.route!=session.route || b.model!=session.model
                || b.authority_generation!=d.generation || b.account_reference.as_deref()!=Some(d.account_reference.as_str())
                || exec.first_collection_id.as_deref()!=Some(source) || exec.current_attempt_id!=b.attempt_id
                || exec.request_sha256!=b.request_sha256 || exec.hard_conflict
                || scope.enrollment_id!=digest(d)? || (new_execution && session.last_provider_collection_id.as_deref()!=Some(source))
                || (n==1 && b.request_sha256!=window.prepared_request_sha256) {
                return Err(conflict("Fable continuation is not descended from the preceding window result"));
            }
        }
    }
    Ok(())
}

pub(super) fn request_key(
    d: &EnrollmentDocument,
    request: &str,
) -> Result<Option<String>, LabError> {
    let Some(Owner { investigator_id, context_id, .. }) = owner(&d.selection)
    else { return Ok(None) };
    validate_digest(&d.activation_id)?;
    validate_digest(request)?;
    let mut scope = json!({"investigator_id":investigator_id,"context_id":context_id,"request_sha256":request});
    if d.fable_window.is_some() {
        scope["profile"] = json!(FABLE_WINDOW);
    } else if matches!(d.selection, Selection::KimiSessionProviderV1 { .. }) {
        // A running or ambiguous request cannot become new work when its release rotates.
        scope["profile"] = json!("kimi_session_provider_v1");
    } else {
        scope["activation_id"] = json!(d.activation_id);
    }
    Ok(Some(key("reserved_paid_owned_request", &digest(&scope)?)))
}
pub(super) fn bind_request(
    c: &Envelope,
    r: &impl StateReader,
    d: &EnrollmentDocument,
    request: &str,
    execution_id: &str,
) -> Result<Option<Entity>, LabError> {
    let Some(k) = request_key(d, request)? else {
        return Ok(None);
    };
    validate_id(execution_id)?;
    require_precondition(c, &k)?;
    if c.preconditions.get(&k).copied() != Some(0) || read(r, &k)?.is_some() {
        return Err(conflict(
            "owned paid request already reserved by an execution",
        ));
    }
    Ok(Some(created(
        "reserved_paid_owned_request",
        k.strip_prefix("reserved_paid_owned_request:")
            .ok_or_else(|| corrupt("owned request key kind"))?,
        json!({"schema_version":1,
        "activation_id":d.activation_id,"request_sha256":request,"execution_id":execution_id}),
    )))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuerUsage {
    schema_version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none", deserialize_with = "a::present_digest")]
    activation_id: Option<String>,
    issuer_sha256: String,
    aggregate_reservation_nano_usd: Money,
    allocated_nano_usd: Total,
    #[serde(default, skip_serializing_if="std::collections::BTreeMap::is_empty")]
    owners: std::collections::BTreeMap<String,Total>,
}
pub(super) fn issuer_key(d: &EnrollmentDocument) -> Result<Option<String>, LabError> {
    let Some((issuer_sha256, _)) = issuer(&d.selection) else { return Ok(None) };
    validate_digest(&d.activation_id)?;
    validate_digest(issuer_sha256)?;
    let scope = if d.fable_window.is_some() {
        json!({"profile":FABLE_WINDOW,"issuer_sha256":issuer_sha256})
    } else if matches!(d.selection, Selection::KimiSessionProviderV1 { .. }) {
        json!({"profile":"kimi_session_provider_v1","issuer_sha256":issuer_sha256})
    } else {
        json!({"activation_id":d.activation_id,"issuer_sha256":issuer_sha256})
    };
    Ok(Some(key("reserved_paid_issuer_usage", &digest(&scope)?)))
}
pub(super) fn charge_issuer(
    c: &Envelope,
    r: &impl StateReader,
    d: &EnrollmentDocument,
    amount: Money,
) -> Result<Option<Entity>, LabError> {
    let Some((issuer_sha256, issuer_aggregate_reservation_nano_usd)) = issuer(&d.selection)
    else { return Ok(None) };
    let (schema_version, activation_id) = if d.fable_window.is_some() {
        (3,None)
    } else if matches!(d.selection, Selection::KimiSessionProviderV1 { .. }) {
        (2, None)
    } else {
        (1, Some(d.activation_id.clone()))
    };
    let k = issuer_key(d)?.ok_or_else(|| corrupt("session issuer key missing"))?;
    require_precondition(c, &k)?;
    let old = read(r, &k)?;
    if c.preconditions.get(&k).copied() != Some(old.as_ref().map_or(0, |e| e.version)) {
        return Err(conflict("issuer allocation precondition changed"));
    }
    let mut owners=std::collections::BTreeMap::new();
    let prior = if let Some(e) = &old {
        let usage: IssuerUsage = parse_stored(&e.data)?;
        if usage.schema_version != schema_version
            || usage.activation_id != activation_id
            || usage.issuer_sha256 != issuer_sha256
            || usage.aggregate_reservation_nano_usd != issuer_aggregate_reservation_nano_usd
            || usage.allocated_nano_usd.get() < 0
        {
            return Err(corrupt("issuer allocation identity differs"));
        }
        owners=usage.owners;
        if d.fable_window.is_some() {
            let sum=owners.values().try_fold(0i128,|sum,x| if x.get()>0 {sum.checked_add(x.get())} else {None});
            if sum!=Some(usage.allocated_nano_usd.get()) {return Err(corrupt("Fable owner allocations differ from total"));}
        } else if !owners.is_empty() {return Err(corrupt("unexpected window owners"));}
        usage.allocated_nano_usd.get()
    } else {
        0
    };
    let next = prior
        .checked_add(i128::from(amount.get()))
        .ok_or_else(|| invalid("issuer allocation overflow"))?;
    if amount == Money::ZERO || next > i128::from(issuer_aggregate_reservation_nano_usd.get()) {
        return Err(conflict("issuer aggregate allocation exhausted"));
    }
    if d.fable_window.is_some() {
        let who=owner(&d.selection).ok_or_else(|| invalid("Fable window owner missing"))?;
        let prior=owners.get(who.investigator_id).map_or(0, |x|x.get());
        let used=prior.checked_add(amount.get().into()).ok_or_else(|| invalid("window allocation overflow"))?;
        if amount!=d.maximum_reservation_nano_usd || used>i128::from(d.aggregate_reservation_nano_usd.get()) {
            return Err(conflict("Fable owner gross window exhausted"));
        }
        owners.insert(who.investigator_id.to_owned(),Total::try_from(used.to_string()).map_err(|_|invalid("invalid owner gross amount"))?);
    }
    let value = to_value(IssuerUsage {
        owners,
        schema_version,
        activation_id,
        issuer_sha256: issuer_sha256.into(),
        aggregate_reservation_nano_usd: issuer_aggregate_reservation_nano_usd,
        allocated_nano_usd: Total::try_from(next.to_string())
            .map_err(|_| invalid("issuer allocation amount"))?,
    })?;
    Ok(Some(match old {
        Some(e) => changed(e, value)?,
        None => created(
            "reserved_paid_issuer_usage",
            k.strip_prefix("reserved_paid_issuer_usage:")
                .ok_or_else(|| corrupt("issuer key kind"))?,
            value,
        ),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[derive(Default)]
    struct Memory(BTreeMap<String, Entity>);
    impl StateReader for Memory {
        fn entity(&self, k: &str) -> Result<Option<Entity>, LabError> {
            Ok(self.0.get(k).cloned())
        }
    }
    fn document(session: &str) -> EnrollmentDocument {
        serde_json::from_value(json!({"schema_version":1,"profile":PROFILE,"generation":"generation","handoff_id":"1".repeat(64),
            "activation_id":"2".repeat(64),"activation_current_version":1,"budget_id":"budget","released_authority_nano_usd":100,
            "retained_spent_floor_nano_usd":"0","retained_hold_floor_nano_usd":"0","exposure_mapping_sha256":"3".repeat(64),
            "source_inventory_sha256":"4".repeat(64),"account_reference":"account","workspace_id":null,"sender_config_sha256":"5".repeat(64),
            "cost_policy_sha256":digest(&session).unwrap(),"selection":{"kind":"session_provider","capability_id":"provider",
            "target_enrollment_sha256":"6".repeat(64),"adapter_release_sha256":"7".repeat(64),"maximum_output_tokens":512,
            "issuer_sha256":"8".repeat(64),"issuer_aggregate_reservation_nano_usd":20,"investigator_id":session,"context_id":"context",
            "initial_request_sha256":"9".repeat(64),"maximum_turns":2},"maximum_reservation_nano_usd":10,"aggregate_reservation_nano_usd":20,
            "maximum_timeout_seconds":30,"maximum_request_bytes":4096,"maximum_response_bytes":null,
            "valid_from_unix_seconds":1,"valid_until_unix_seconds":60})).unwrap()
    }
    fn command(m: &Memory, d: &EnrollmentDocument) -> Envelope {
        let key = issuer_key(d).unwrap().unwrap();
        Envelope {
            schema_version: 2,
            command_id: "charge".into(),
            command_type: "execution.submit".into(),
            expected_head: None,
            payload: json!({}),
            preconditions: BTreeMap::from([(key.clone(), m.0.get(&key).map_or(0, |e| e.version))]),
        }
    }
    fn window_document(owner:&str) -> EnrollmentDocument {
        let mut d=document(owner);
        d.schema_version=2;d.profile=FABLE_WINDOW.into();
        d.fable_window=Some(FableWindow{first_turn_index:2,prepared_request_sha256:"a".repeat(64)});
        if let Selection::SessionProvider{issuer_aggregate_reservation_nano_usd,maximum_turns,..}=&mut d.selection {
            *issuer_aggregate_reservation_nano_usd=Money::try_from(40).unwrap();*maximum_turns=6;
        }
        d
    }

    #[test]
    fn kimi_renewal_round_trips_with_the_original_session_ceiling() {
        let legacy = document("kimi-owner");
        let mut wire = to_value(&legacy).unwrap();
        assert!(wire.get("kimi_window").is_none());
        wire["schema_version"] = json!(3);
        wire["profile"] = json!(crate::reserved_paid::KIMI_WINDOW);
        wire["selection"]["kind"] = json!("kimi_session_provider_v1");
        wire["selection"]["maximum_turns"] = json!(6);
        wire["selection"]["issuer_aggregate_reservation_nano_usd"] = json!(120);
        wire["aggregate_reservation_nano_usd"] = json!(60);
        wire["kimi_window"] = json!({
            "prepared_request_sha256":"a".repeat(64),
            "first_turn_index":4,
            "return_message_id":"return",
            "return_message_sha256":"b".repeat(64),
            "shared_outcome_grant":{"grant_id":"outcomes","version":1,"artifact_sha256":"c".repeat(64)}
        });
        let retained: EnrollmentDocument = payload(&wire).unwrap();
        validate_document(&retained).unwrap();
        assert_eq!(to_value(&retained).unwrap(), wire);
        let mut changed = retained.clone();
        changed.kimi_window.as_mut().unwrap().first_turn_index = 5;
        assert!(validate_document(&changed).is_err());
        let mut changed = retained;
        changed.kimi_window = None;
        assert!(validate_document(&changed).is_err());
    }

    #[test]
    fn renewal_caps_survive_changed_activation_and_reenrollment() {
        let a=window_document("owner-a");
        let b=window_document("owner-b");
        validate_document(&a).unwrap();
        let first = "a".repeat(64);
        let next = "b".repeat(64);
        assert_eq!(a.fable_window_offset(2,&first).unwrap(),Some(0));
        assert_eq!(a.fable_window_offset(3,&next).unwrap(),Some(1));
        for (turn, request) in [(1,&first),(2,&next),(3,&first),(4,&next)] {
            assert!(a.fable_window_offset(turn,request).is_err());
        }
        let mut legacy=a.clone();legacy.schema_version=1;legacy.profile=PROFILE.into();
        assert!(validate_document(&legacy).is_err());
        let mut beyond=a.clone();beyond.fable_window.as_mut().unwrap().first_turn_index=5;
        assert!(validate_document(&beyond).is_err());
        let mut m=Memory::default();
        let mut a2=a.clone();a2.activation_id="f".repeat(64);a2.cost_policy_sha256="1".repeat(64);
        for d in [&a,&a2,&b,&b] {
            let write=charge_issuer(&command(&m,d),&m,d,d.maximum_reservation_nano_usd).unwrap().unwrap();
            m.0.insert(write.key.clone(),write);
            if std::ptr::eq(d,&a2) {
                assert!(charge_issuer(&command(&m,&a),&m,&a,a.maximum_reservation_nano_usd).is_err());
            }
        }
        assert!(charge_issuer(&command(&m,&b),&m,&b,b.maximum_reservation_nano_usd).is_err());
        assert_eq!(issuer_key(&a).unwrap(),issuer_key(&a2).unwrap());
        assert_eq!(request_key(&a,&"a".repeat(64)).unwrap(),request_key(&a2,&"a".repeat(64)).unwrap());
        let fixed=key("reserved_paid_fable_window_owner",&digest(&json!({"investigator_id":"owner-a","context_id":"context"})).unwrap());
        let mut c=command(&m,&a);c.preconditions.insert(fixed.clone(),0);
        let claim=window_owner_claim(&c,&m,&a,&digest(&a).unwrap()).unwrap().unwrap();
        assert_eq!(fixed,claim.key);m.0.insert(fixed,claim);
        if let Selection::SessionProvider{issuer_sha256,..}=&mut a2.selection {*issuer_sha256="1".repeat(64);}
        assert!(window_owner_claim(&c,&m,&a2,&digest(&a2).unwrap()).is_err());
    }
    #[test]
    fn issuer_aggregate_is_shared_across_sessions_without_reset_or_refund() {
        let a = document("first");
        let b = document("second");
        validate_document(&a).unwrap();
        validate_document(&b).unwrap();
        assert_ne!(digest(&a).unwrap(), digest(&b).unwrap());
        assert_eq!(issuer_key(&a).unwrap(), issuer_key(&b).unwrap());
        let mut m = Memory::default();
        let stale = command(&m, &a);
        for d in [&a, &b] {
            let write = charge_issuer(&command(&m, d), &m, d, Money::try_from(10).unwrap())
                .unwrap()
                .unwrap();
            m.0.insert(write.key.clone(), write);
        }
        let before = m.0.clone();
        assert!(charge_issuer(&stale, &m, &a, Money::try_from(10).unwrap()).is_err());
        assert!(charge_issuer(&command(&m, &a), &m, &a, Money::try_from(10).unwrap()).is_err());
        assert_eq!(m.0, before);
        let mut later = b.clone();
        later.valid_from_unix_seconds = 61;
        later.valid_until_unix_seconds = 120;
        assert!(charge_issuer(
            &command(&m, &later),
            &m,
            &later,
            Money::try_from(10).unwrap()
        )
        .is_err());
        let mut conflict = b.clone();
        if let Selection::SessionProvider {
            issuer_aggregate_reservation_nano_usd,
            ..
        } = &mut conflict.selection
        {
            *issuer_aggregate_reservation_nano_usd = Money::try_from(30).unwrap();
        }
        assert!(charge_issuer(
            &command(&m, &conflict),
            &m,
            &conflict,
            Money::try_from(10).unwrap()
        )
        .is_err());
    }
    #[test]
    fn issuer_counter_requires_cas_and_legacy_provider_has_no_new_counter() {
        let d = document("first");
        let m = Memory::default();
        let mut c = command(&m, &d);
        c.preconditions.clear();
        assert!(charge_issuer(&c, &m, &d, Money::try_from(10).unwrap()).is_err());
        let mut old = d;
        old.selection = Selection::Provider {
            capability_id: "provider".into(),
            target_enrollment_sha256: "6".repeat(64),
            adapter_release_sha256: "7".repeat(64),
            maximum_output_tokens: 512,
            request_sha256: None,
        };
        assert_eq!(issuer_key(&old).unwrap(), None);
        assert_eq!(request_key(&old, &"a".repeat(64)).unwrap(), None);
        assert!(
            bind_request(&c, &m, &old, &"a".repeat(64), "legacy-execution")
                .unwrap()
                .is_none()
        );
        assert!(charge_issuer(&c, &m, &old, Money::try_from(10).unwrap())
            .unwrap()
            .is_none());
    }
    #[test]
    fn owned_turn_binding_is_atomic_across_enrollments_and_never_refunded() {
        let d = document("owner");
        let request = "a".repeat(64);
        let mut m = Memory::default();
        let k = request_key(&d, &request).unwrap().unwrap();
        let mut c = command(&m, &d);
        c.preconditions.insert(k.clone(), 0);
        let first = bind_request(&c, &m, &d, &request, "execution-one")
            .unwrap()
            .unwrap();
        m.0.insert(k.clone(), first);
        let before = m.0.clone();
        assert!(bind_request(&c, &m, &d, &request, "execution-two").is_err());
        let mut alternate = d.clone();
        alternate.cost_policy_sha256 = "b".repeat(64);
        assert_eq!(request_key(&alternate, &request).unwrap(), Some(k.clone()));
        assert!(bind_request(&c, &m, &alternate, &request, "execution-two").is_err());
        c.preconditions.insert(k, 1);
        assert!(bind_request(&c, &m, &d, &request, "execution-one").is_err());
        assert_eq!(m.0, before);
        let next = "c".repeat(64);
        c.preconditions
            .insert(request_key(&d, &next).unwrap().unwrap(), 0);
        assert!(bind_request(&c, &m, &d, &next, "execution-next")
            .unwrap()
            .is_some());
    }
}
