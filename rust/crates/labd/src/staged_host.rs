//! Existing authenticated commands, with owning staged acquisition phases.
use crate::{with_store_value,ApiError,AppState};
use lab_core::LabError;
use lab_store::existing_host::{StagedServicePreparation,StagedServiceVerified};
use tokio::sync::OwnedSemaphorePermit;

async fn blocking_with_slot<T,F>(slot:OwnedSemaphorePermit,operation:F)->Result<(T,OwnedSemaphorePermit),ApiError>
where T:Send+'static,F:FnOnce()->Result<T,LabError>+Send+'static {
    tokio::task::spawn_blocking(move||operation().map(|result|(result,slot))).await
        .map_err(|_|LabError::Storage("staged host acquisition task unavailable".into()))?
        .map_err(Into::into)
}

pub(crate) async fn qualify(state:AppState,prepared:StagedServicePreparation)->Result<StagedServiceVerified,ApiError>{
    let slot=state.science_slots.clone().try_acquire_owned()
        .map_err(|_|LabError::Conflict("staged host acquisition capacity occupied".into()))?;
    let (acquired,slot)=blocking_with_slot(slot,move||prepared.acquire()).await?;
    let (physical,slot)=with_store_value(state.clone(),move|store|{
        store.finalize_staged_service_physical(acquired).map(|value|(value,slot))
    }).await?;
    let (assembled,slot)=blocking_with_slot(slot,move||physical.assemble()).await?;
    with_store_value(state,move|store|{
        let _slot=slot;
        store.finish_staged_service(assembled)
    }).await
}

#[cfg(test)]
mod tests {
 use super::*;
 use std::{sync::Arc,time::Duration};
 #[tokio::test]
 async fn cancelled_staged_acquisition_retains_actual_running_slot(){
    let slots=Arc::new(tokio::sync::Semaphore::new(1));
    let slot=slots.clone().acquire_owned().await.unwrap();
    let(started,ready)=tokio::sync::oneshot::channel();
    let(release,wait)=std::sync::mpsc::sync_channel(1);
    let task=tokio::spawn(blocking_with_slot(slot,move||{
        started.send(()).unwrap();wait.recv_timeout(Duration::from_secs(5)).unwrap();Ok(())
    }));
    ready.await.unwrap();task.abort();assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(slots.available_permits(),0);release.send(()).unwrap();
    let returned=tokio::time::timeout(Duration::from_secs(5),slots.acquire_owned()).await.unwrap().unwrap();drop(returned);
 }
}
