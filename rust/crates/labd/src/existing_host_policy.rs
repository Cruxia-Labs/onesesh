//! The owner names a policy by digest. A new enrollment needs private,
//! current collector evidence. A retained receipt or revocation does not.
use crate::{with_store_value, ApiError, AppState};
use lab_core::{existing_host, Envelope, LabError};
use lab_store::existing_host::{FixedExistingHostVerifier, PolicyAdmission};

pub(super) async fn execute(
    state: AppState,
    command: Envelope,
) -> Result<lab_store::Receipt, ApiError> {
    if command.command_type == existing_host::staged::ENROLL_COMMAND {
        return execute_staged(state,command).await;
    }
    let request = existing_host::request(&command)?;
    let admission = with_store_value(state.clone(), move |store| {
        store.existing_host_admission(&command)
    }).await?;
    let snapshot = match admission {
        PolicyAdmission::Retained(receipt) => return Ok(receipt),
        PolicyAdmission::Pending(snapshot) => snapshot,
    };
    if matches!(request, existing_host::Command::Enroll(_)) {
        let verifier = state.activation.clone().filter(|v| v.has_existing_host_storage_v3())
            .ok_or_else(|| LabError::Conflict("qualified existing-host collector unavailable".into()))?;
        let permit = state.science_slots.clone().try_acquire_owned()
            .map_err(|_| LabError::Conflict("existing-host acquisition capacity occupied".into()))?;
        // Actual collection is outside the sole Store lock. This closes the
        // selected storage join, not the remaining whole-host resource proof.
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            let prepared = snapshot.prepare_storage_v3(&verifier)?;
            if !prepared.is_fresh() {
                return Err(LabError::Conflict("existing-host storage acquisition expired".into()));
            }
            // No publication, enrollment, reservation or permission is created
            // until the independent physical/operational closure is qualified.
            Err::<lab_store::Receipt, LabError>(LabError::Conflict(
                "existing-host storage acquired; complete physical resource proof remains unavailable".into(),
            ))
        }).await.map_err(|_| LabError::Storage("existing-host acquisition task unavailable".into()))?
            .map_err(Into::into)
    } else {
        let verified = snapshot.verify(&FixedExistingHostVerifier::unavailable())?;
        with_store_value(state, move |store| store.execute_existing_host_policy(verified)).await
    }
}

async fn execute_staged(state:AppState,command:Envelope)->Result<lab_store::Receipt,ApiError>{
    use lab_store::existing_host::{StagedServiceAdmission,StagedServiceVerified};
    let inspector=state.existing_host_inspector.clone();
    let verifier=state.activation.clone();
    let admission=with_store_value(state.clone(),move|store|{
        store.prepare_staged_service_enrollment(&command,inspector,verifier)
    }).await?;
    let prepared=match admission {
        StagedServiceAdmission::Retained(receipt)=>return Ok(receipt),
        StagedServiceAdmission::Pending(prepared)=>prepared,
    };
    let verified=crate::staged_host::qualify(state.clone(),prepared).await?;
    let StagedServiceVerified::Enrollment(verified)=verified else {
        return Err(LabError::Invalid("staged enrollment returned a start capability".into()).into());
    };
    with_store_value(state,move|store|store.execute_existing_host_policy(verified)).await
}
