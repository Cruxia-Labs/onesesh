//! Administrative HTTP entry point for the single installed OLMo image.
use super::*;
use lab_core::Envelope;
use lab_store::{Receipt, admin_registry_execution::{RegistryAdmission, RegistryObservationCommit,
    RegistryReport, RegistryStartAdmission, RegistryStartCommit, oci_readback::OciCollection},
    registry_policy::QualifiedOciPublication};
use serde_json::{json, Value};
use std::sync::MutexGuard;

fn publication_steps(
    enrollment:&str, scope_sha:&str, entry:&lab_core::execution::ScopeEntry,
    owner:&str, document:&lab_core::reserved_paid::EnrollmentDocument,
) -> Result<Value,LabError> {
    use lab_core::admin_registry as ar;
    // These names follow the stable scientific-independent target, never an
    // expiring IAM session. Reopening the release cannot mint another attempt.
    let semantic=ar::semantic_sha256(&entry.specification_sha256)?;
    let corrected = owner == lab_core::admin_registry_policy::CORRECTED_OWNER;
    let identity = if corrected {
        lab_core::admin_registry_policy::corrected_id(&semantic)?
    } else {
        semantic.clone()
    };
    let base=format!("oci-{identity}");
    let scope=format!("{base}-scope");
    let execution=format!("{base}-execution");
    let attempt=format!("{base}-attempt");
    let worker=format!("{base}-sender");
    let h=&document.handoff_id;
    let mut keys=vec![
        "lab:control".into(), "authority_handoff_current:active".into(),
        format!("authority_handoff:{h}"),format!("authority_activation_current:{h}"),
        format!("inherited_exposure_current:{h}"),format!("inherited_exposure:{}",document.exposure_mapping_sha256),
        format!("budget:{}",document.budget_id),format!("reserved_paid_enrollment:{enrollment}"),
        format!("reserved_paid_revocation:{enrollment}"),format!("reserved_paid_usage:{enrollment}"),
        format!("admin_registry_owner:{owner}"),format!("admin_registry_scope:{scope}"),format!("reserved_paid_scope:{scope}"),
        format!("execution_scope:{scope}"),format!("operational_scope:{scope}"),format!("execution_spec:{semantic}"),
        format!("execution:{execution}"),format!("operational_execution:{execution}"),format!("attempt:{attempt}"),
        "resource_capacity:cpu".into(),format!("worker:{worker}"),ar::slot_key()?,
    ];
    if corrected {
        let original = format!("oci-{semantic}");
        keys.extend([
            format!("admin_registry_retirement:{original}-attempt"),
            format!("attempt:{original}-attempt"),
            format!("execution:{original}-execution"),
            format!("execution_spec:{identity}"),
        ]);
    }
    let mut steps=serde_json::Map::new();
    for (name,kind,payload) in [
        ("enroll","reserved_paid.enroll",json!({"enrollment_sha256":enrollment})),
        ("scope","admin_registry.scope_admit",json!({"scope_id":scope,"scope_sha256":scope_sha})),
        ("submit","execution.submit",json!({"scope_id":scope,"execution_id":execution,"attempt_id":attempt,
            "specification_sha256":entry.specification_sha256,"instrument_sha256":entry.instrument_sha256,
            "request_sha256":entry.request_sha256,"replication_of":null,"resource_class":"cpu",
            "reservation_nano_usd":entry.maximum_reservation_nano_usd})),
        ("claim","attempt.claim",json!({"attempt_id":attempt,"worker_id":worker})),
        ("consume","attempt.consume_start",json!({"attempt_id":attempt,"worker_id":worker})),
    ] {
        steps.insert(name.into(),json!({"schema_version":2,"type":kind,"payload":payload,"command_id":format!("{base}-{name}")}));
    }
    Ok(json!({"precondition_keys":keys,"steps":steps,"attempt_id":attempt,"execution_id":execution}))
}

fn lock(state:&AdministrativeState)->Result<MutexGuard<'_,Store>,LabError>{
    state.store.lock().map_err(|_|LabError::Storage("administrative store lock poisoned".into()))
}
fn receipt(r:Receipt)->Result<Value,LabError>{serde_json::to_value(r).map_err(|_|LabError::Storage("receipt encoding failed".into()))}

fn selected(state:&AdministrativeState)->Result<Arc<QualifiedOciPublication>,LabError>{
    let mut slot=state.publication_policy.lock().map_err(|_|LabError::Storage("OCI selection lock poisoned".into()))?;
    if let Some(q)=&*slot {
        q.check_current()?;
        return Ok(q.clone());
    }
    let ctx=lock(state)?.capture_registry_policy()?;
    let q=Arc::new(QualifiedOciPublication::inspect_selected(ctx)?);
    *slot=Some(q.clone());
    Ok(q)
}

/// Prepare content-addressed inputs from the installed, observed selection.
/// This explicit administrative action creates no reservation or transport.
pub(super) async fn prepare(State(state):State<AdministrativeState>,body:Bytes)->Result<Response,crate::ApiError>{
    if !state.source_bound {return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());}
    let slot=state.publication_slots.clone().try_acquire_owned()
        .map_err(|_|LabError::Conflict("an administrative publication command is in progress".into()))?;
    let refs=tokio::task::spawn_blocking(move||->Result<Value,LabError>{
        use lab_core::{admin_registry as ar, execution as ex, reserved_paid as paid};
        let _slot=slot;
        let selection=selected(&state)?;
        let document=selection.enrollment_document();
        let declaration=&selection.view().declaration;
        let archive=lock(&state)?.artifacts();
        let save=|v:Value|->Result<String,LabError>{
            let raw=lab_core::canonical_record_bytes(&v)?;
            archive.put(&raw).map(|r|r.sha256).map_err(|_|LabError::Storage("cannot retain OCI input".into()))
        };
        let enrollment=save(json!(document))?;
        if !body.is_empty() {
            if body.len() as u64!=declaration.implementation_directive.size_bytes ||
                lab_artifacts::digest(&body)!=declaration.implementation_directive.sha256 {
                return Err(LabError::Invalid("bytes differ from the selected publication directive".into()));
            }
            archive.put(&body).map_err(|_|LabError::Storage("cannot retain selected publication directive".into()))?;
        }
        let directive=archive.read(&declaration.implementation_directive.sha256)
            .map_err(|_|LabError::Invalid("selected publication directive is unavailable".into()))?;
        if directive.len() as u64 != declaration.implementation_directive.size_bytes {
            return Err(LabError::Invalid("selected publication directive size changed".into()));
        }
        let binding=ar::Binding{enrollment_id:enrollment.clone(),declaration:declaration.clone(),
            sender_config_sha256:document.sender_config_sha256.clone(),cost_policy_sha256:document.cost_policy_sha256.clone()};
        let instrument=ar::Instrument{schema_version:2,profile:ar::OCI_PROFILE.into(),purpose:binding.clone(),
            timeout_seconds:document.maximum_timeout_seconds,maximum_request_bytes:document.maximum_request_bytes,
            maximum_response_bytes:document.maximum_response_bytes.ok_or_else(||LabError::Invalid("missing OCI response limit".into()))?};
        let request=ar::Request{schema_version:2,declaration:declaration.clone()};
        ar::validate_request(&instrument,&lab_core::canonical_record_bytes(&json!(request))?)?;
        let entry=ex::ScopeEntry{specification_sha256:save(ar::specification(&binding)?)?,
            instrument_sha256:save(json!(instrument))?,request_sha256:save(json!(request))?,
            resource_class:ex::ResourceClass::Cpu,maximum_reservation_nano_usd:document.maximum_reservation_nano_usd,
            grant_ids:vec![],source_model_id:None,remote_tiny_transport:None};
        let scope=ar::AdministrativeScopeDocument{schema_version:2,profile:ar::OCI_PROFILE.into(),
            owner_id:declaration.owner_id.clone(),implementation_directive:declaration.implementation_directive.clone(),
            budget_id:document.budget_id.clone(),enrollment_id:enrollment.clone(),entry:entry.clone()};
        let scope_sha256=save(json!(scope))?;
        let submission=publication_steps(&enrollment,&scope_sha256,&entry,&declaration.owner_id,document)?;
        Ok(json!({"enrollment_id":enrollment,"scope_sha256":scope_sha256,"entry":entry,"submission":submission,
            "declaration_sha256":paid::digest(declaration)?,"owner_id":declaration.owner_id,"budget":document.budget_id}))
    }).await.map_err(|_|LabError::Storage("OCI preparation task unavailable".into()))??;
    Ok(Json(refs).into_response())
}

fn collect(state:&AdministrativeState,report:RegistryReport)->Result<Receipt,LabError>{
    let captured=lock(state)?.capture_oci_publication(report)?;
    let report=match captured {
        OciCollection::AlreadyObserved{receipt,..}=>return Ok(receipt),
        OciCollection::Pending(snapshot)=>snapshot.verify()?,
    };
    let admission={
        let store=lock(state)?;
        let envelope=store.registry_observation_command(&report)?;
        store.registry_report_admission(&envelope,&report)?
    };
    match admission {
        RegistryAdmission::Retained(r)|RegistryAdmission::AlreadyObserved{receipt:r,..}=>Ok(r),
        RegistryAdmission::Pending(snapshot)=>{
            let verified=snapshot.verify_report()?;
            match lock(state)?.execute_registry_observation(verified)? {
                RegistryObservationCommit::Receipt(r)|RegistryObservationCommit::AlreadyObserved{receipt:r,..}=>Ok(r),
            }
        }
    }
}

fn authorized(state:&AdministrativeState,envelope:&Envelope)->Result<Value,LabError>{
    if envelope.command_type=="admin_registry.reconcile_publication" {
        use lab_store::admin_registry_execution::oci_readback::OciReconciliationAdmission;
        let admission = lock(state)?.capture_oci_reconciliation(envelope)?;
        return match admission {
            OciReconciliationAdmission::Retained(prior) => receipt(prior),
            OciReconciliationAdmission::Pending(pending) => {
                let verified = pending.verify()?;
                receipt(lock(state)?.execute_administrative_registry(verified)?)
            }
        };
    }
    if envelope.command_type=="admin_registry.retire_partial" {
        use lab_store::admin_registry_execution::oci_readback::RetirementAdmission;
        let admission = lock(state)?.registry_retirement_admission(envelope)?;
        return match admission {
            RetirementAdmission::Retained(prior) => receipt(prior),
            RetirementAdmission::Pending(pending) => {
                let verified = pending.verify()?;
                receipt(lock(state)?.execute_administrative_registry(verified)?)
            }
        };
    }
    if envelope.command_type=="attempt.consume_start" {
        let pending=match lock(state)?.registry_start_admission(envelope)? {
            RegistryStartAdmission::Retained(r)=>return receipt(r),
            RegistryStartAdmission::Pending(p)=>p,
        };
        let start=pending.prepare_oci(selected(state)?)?;
        let committed=lock(state)?.consume_registry_start(start)?;
        return match committed {
            RegistryStartCommit::Retained(r)=>receipt(r),
            RegistryStartCommit::Fresh{receipt:start,permit}=>{
                // The Store mutex is free while the remote transfer proceeds.
                let report=permit.send()?;
                let result=collect(state,report)?;
                Ok(json!({"consumption":start,"observation":result}))
            }
        };
    }
    match envelope.command_type.as_str() {
        "reserved_paid.enroll"|"admin_registry.scope_admit"|"execution.submit"|"attempt.claim"=>{},
        _=>return Err(LabError::Invalid("unsupported OCI publication command".into())),
    }
    let admission=lock(state)?.administrative_registry_admission(envelope)?;
    let pending=match admission {
        RegistryAdmission::Retained(r)=>return receipt(r),
        RegistryAdmission::Pending(p)=>p,
        RegistryAdmission::AlreadyObserved{..}=>return Err(LabError::Invalid("unexpected publication admission".into())),
    };
    let enrolled=selected(state)?.enrollment_policy()?;
    let verified=pending.verify(&enrolled)?;
    receipt(lock(state)?.execute_administrative_registry(verified)?)
}

pub(super) async fn command(State(state):State<AdministrativeState>,headers:HeaderMap,
    body:Result<Bytes,axum::extract::rejection::BytesRejection>)->Result<Response,crate::ApiError>{
    if !state.source_bound {return Ok(StatusCode::SERVICE_UNAVAILABLE.into_response());}
    let mut types=headers.get_all(CONTENT_TYPE).iter();
    let json=types.next().and_then(|v|v.to_str().ok()).and_then(|v|v.split(';').next())
        .is_some_and(|m|m.trim().eq_ignore_ascii_case("application/json"));
    if !json||types.next().is_some(){return Err(LabError::Invalid("one application/json content type required".into()).into());}
    let body=body.map_err(|_|LabError::Invalid("invalid OCI command size".into()))?;
    let envelope=lab_core::decode_envelope(&body)?;
    let slot=state.publication_slots.clone().try_acquire_owned()
        .map_err(|_|LabError::Conflict("an administrative publication command is in progress".into()))?;
    let result=tokio::task::spawn_blocking(move||{
        let _slot=slot;
        authorized(&state,&envelope)
    }).await.map_err(|_|LabError::Storage("publication task unavailable".into()))??;
    Ok(Json(result).into_response())
}
