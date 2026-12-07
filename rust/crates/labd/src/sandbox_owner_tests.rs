//! Real disposable Store/thread/cancellation fixtures. Private inert closures
//! below exercise ownership only, never mint a production runtime or SDK origin.
use super::*;
use axum::http::header::CONTENT_TYPE;
use std::{
    future::Future,
    sync::atomic::{AtomicUsize, Ordering},
};

fn state(root: &std::path::Path) -> AppState {
    AppState {
        store: Arc::new(Mutex::new(
            Store::create(&root.join("lab.db"), "sandbox-owner-fixture").unwrap(),
        )),
        token: Arc::new(vec![b'x'; 32]),
        science_slots: Arc::new(Semaphore::new(2)),
        tiny: None,
        provider: None,
        handoff: None,
        activation: None,
        existing_host_inspector: None,
        exposure: None,
        remote_worker: Arc::new(crate::remote_worker::RemoteWorkerIngress::unavailable()),
    }
}
fn command(id: &str) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: BTreeMap::new(),
        command_type: "session.create".into(),
        payload: json!({"session_id":id}),
    }
}
fn receipt() -> Receipt {
    Receipt {
        command_id: "consume-fixture".into(),
        request_hash: "1".repeat(64),
        sequence: 7,
        head: "2".repeat(64),
        outcome: json!({"status":"start_consumed"}),
    }
}
fn ownership() -> (
    Arc<PhaseOwner>,
    Arc<OwnedSemaphorePermit>,
    Arc<Semaphore>,
    Arc<Semaphore>,
    Arc<Mutex<BTreeMap<String, Flight>>>,
) {
    let rpc = Arc::new(Semaphore::new(1));
    let pending = Arc::new(Semaphore::new(1));
    let flights = Arc::new(Mutex::new(BTreeMap::new()));
    flights.lock().unwrap().insert(
        "fixture".into(),
        Flight {
            attempt: "attempt-fixture".into(),
            phase: "create".into(),
        },
    );
    (
        Arc::new(PhaseOwner {
            _flight: FlightGuard {
                flights: flights.clone(),
                id: "fixture".into(),
            },
            _rpc: rpc.clone().try_acquire_owned().unwrap(),
        }),
        Arc::new(pending.clone().try_acquire_owned().unwrap()),
        rpc,
        pending,
        flights,
    )
}
fn launch() -> Vec<u8> {
    lab_core::canonical_record_bytes(&json!({"schema_version":2,"profile":"rust_remote_tiny_launch_v2",
        "authority_generation":"generated","execution_id":"execution-fixture","attempt_id":"attempt-fixture",
        "worker_id":"worker-fixture","request_nonce":"1".repeat(64),"request_sha256":"2".repeat(64),
        "tiny_instrument_sha256":"3".repeat(64),"adapter_release_sha256":"4".repeat(64),
        "worker_release_sha256":"5".repeat(64),"image_manifest_sha256":"6".repeat(64),
        "capability":"PRIVATE-GENERATED-CAPABILITY-CANARY"})).unwrap()
}

#[test]
fn unavailable_verifier_cannot_construct_owner_driver_or_an_uploaded_origin() {
    assert!(SandboxOwnerDriver::new(Arc::new(FixedWorkerVerifier::unavailable())).is_err());
    let fake = json!({"command":command("one"),"launch_base64":STANDARD.encode(launch()),"issuer_authenticated":true});
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, "application/json".parse().unwrap());
    assert!(science::parse::<StartRequest>(
        &headers,
        Ok(Bytes::from(serde_json::to_vec(&fake).unwrap()))
    )
    .is_err());
}

#[test]
fn launch_is_bounded_closed_private_v2_data_not_a_function_or_rpc_selector() {
    let raw = launch();
    assert_eq!(decode_launch(&STANDARD.encode(&raw)).unwrap(), raw);
    let mut value: Value = serde_json::from_slice(&raw).unwrap();
    value["schema_version"] = json!(1);
    value["profile"] = json!("rust_remote_tiny_launch_v1");
    assert!(
        decode_launch(&STANDARD.encode(lab_core::canonical_record_bytes(&value).unwrap())).is_err()
    );
    value["schema_version"] = json!(2);
    value["profile"] = json!("rust_remote_tiny_launch_v2");
    value["method"] = json!("SandboxCreate");
    assert!(
        decode_launch(&STANDARD.encode(lab_core::canonical_record_bytes(&value).unwrap())).is_err()
    );
    for value in [
        String::new(),
        "!".into(),
        STANDARD.encode(vec![0u8; MAX_LAUNCH + 1]),
    ] {
        assert!(decode_launch(&value).is_err());
    }
}

#[test]
fn internal_observation_ids_bind_exact_consumption_and_never_contain_private_launch() {
    let r = receipt();
    let a = observation_command(&r, "attempt-fixture", "create").unwrap();
    assert_eq!(
        lab_core::request_hash(&a).unwrap(),
        lab_core::request_hash(&observation_command(&r, "attempt-fixture", "create").unwrap())
            .unwrap()
    );
    for (id, p) in [
        ("attempt-other", "create"),
        ("attempt-fixture", "bootstrap"),
    ] {
        assert_ne!(
            a.command_id,
            observation_command(&r, id, p).unwrap().command_id
        );
    }
    let mut newer = r.clone();
    newer.sequence += 1;
    assert_ne!(
        a.command_id,
        observation_command(&newer, "attempt-fixture", "create")
            .unwrap()
            .command_id
    );
    newer = r;
    newer.head = "3".repeat(64);
    assert_ne!(
        a.command_id,
        observation_command(&newer, "attempt-fixture", "create")
            .unwrap()
            .command_id
    );
    core::validate(&a).unwrap();
    let shown = serde_json::to_string(&a).unwrap();
    assert!(!shown.contains("CAPABILITY"));
    assert!(!shown.contains("raw_base64"));
}

#[test]
fn phase_status_is_an_allowlist_of_metadata_never_private_originals_or_grants() {
    let original = remote::ObjectRef {
        sha256: "a".repeat(64),
        size_bytes: 1024,
    };
    let o = core::PhaseObservation {
        attempt_id: "attempt-fixture".into(),
        observation_id: "observation-fixture".into(),
        phase: "create".into(),
        state: "unknown".into(),
        sandbox_id: None,
        task_id: None,
        prepared: original.clone(),
        source_original: original.clone(),
        raw_response: Some(original),
        consumption_command_id: "consume-fixture".into(),
        consumption_sequence: 7,
        on_time: false,
    };
    let shown = phase_view(&o);
    assert_eq!(
        shown
            .as_object()
            .unwrap()
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>(),
        [
            "observation_id",
            "state",
            "sandbox_id",
            "task_id",
            "on_time"
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    );
    assert_eq!(shown["state"], "unknown");
    let raw = shown.to_string();
    for denied in [
        "source_original",
        "prepared",
        "raw_response",
        "capability",
        "compute_grant",
        "token_info",
    ] {
        assert!(!raw.contains(denied));
    }
}

#[tokio::test]
async fn exact_retained_command_returns_same_receipt_without_another_effect_or_writer_change() {
    let t = tempfile::tempdir().unwrap();
    let state = state(t.path());
    let c = command("exact");
    let created = c.clone();
    let first = with_store_value(state.clone(), move |store| store.execute(&created))
        .await
        .unwrap();
    let info = with_store_value(state.clone(), |store| store.info())
        .await
        .unwrap();
    let calls = AtomicUsize::new(0);
    for _ in 0..2 {
        let exact = c.clone();
        let stored = with_store_value(state.clone(), move |store| retained(store, &exact))
            .await
            .unwrap();
        if stored.is_none() {
            calls.fetch_add(1, Ordering::SeqCst);
        }
        assert_eq!(stored.unwrap(), first);
    }
    assert_eq!(calls.load(Ordering::SeqCst), 0);
    let mut changed = c;
    changed.payload = json!({"session_id":"different"});
    assert!(
        with_store_value(state.clone(), move |store| retained(store, &changed))
            .await
            .is_err()
    );
    assert_eq!(
        with_store_value(state, |store| store.info()).await.unwrap(),
        info
    );
}

#[tokio::test(flavor = "current_thread")]
async fn real_store_writer_remains_available_while_inert_external_wait_is_pending() {
    let t = tempfile::tempdir().unwrap();
    let state = state(t.path());
    let (owner, capacity, rpc, _, _) = ownership();
    let (entered, started) = oneshot::channel();
    let (release, waiting) = std::sync::mpsc::sync_channel(1);
    let task = tokio::spawn(outside_store((owner, capacity), move || {
        let _ = entered.send(());
        waiting.recv().map_err(|_| unavailable())?;
        Ok(())
    }));
    started.await.unwrap();
    assert_eq!(rpc.available_permits(), 0);
    let result = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        with_store_value(state.clone(), |store| {
            store.execute(&command("during-external-wait"))
        }),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(result.command_id, "during-external-wait");
    assert!(!task.is_finished());
    release.send(()).unwrap();
    task.await.unwrap().unwrap();
    assert_eq!(rpc.available_permits(), 1);
    with_store_value(state, |store| store.verify())
        .await
        .unwrap();
}

#[tokio::test(flavor = "current_thread")]
async fn canceling_external_wait_does_not_release_guard_until_actual_thread_finishes() {
    let (owner, capacity, rpc, pending, flights) = ownership();
    let (entered, started) = oneshot::channel();
    let (release, waiting) = std::sync::mpsc::sync_channel(1);
    let (finished, done) = oneshot::channel();
    let task = tokio::spawn(outside_store((owner, capacity), move || {
        let _ = entered.send(());
        let _ = waiting.recv();
        let _ = finished.send(());
        Ok(())
    }));
    started.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        (rpc.available_permits(), pending.available_permits()),
        (0, 0)
    );
    assert_eq!(flights.lock().unwrap().len(), 1);
    release.send(()).unwrap();
    done.await.unwrap();
    let permit = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        rpc.clone().acquire_owned(),
    )
    .await
    .unwrap()
    .unwrap();
    let recovered_pending = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        pending.clone().acquire_owned(),
    )
    .await
    .unwrap()
    .unwrap();
    drop(recovered_pending);
    assert_eq!(pending.available_permits(), 1);
    assert!(flights.lock().unwrap().is_empty());
    drop(permit);
}

#[tokio::test(flavor = "current_thread")]
async fn queued_store_work_keeps_ownership_after_its_waiter_is_canceled() {
    let t = tempfile::tempdir().unwrap();
    let state = state(t.path());
    let held = state.store.lock().unwrap();
    let (owner, capacity, rpc, pending, flights) = ownership();
    let selected = state.clone();
    let (polled, was_polled) = oneshot::channel();
    let (finished, done) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut work = Box::pin(phase_store(selected, owner, capacity, move |store| {
            let receipt = store.execute(&command("after-canceled-store-wait"))?;
            let _ = finished.send(());
            Ok(receipt)
        }));
        std::future::poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let _ = polled.send(());
        work.await
    });
    was_polled.await.unwrap();
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    assert_eq!(
        (rpc.available_permits(), pending.available_permits()),
        (0, 0)
    );
    drop(held);
    done.await.unwrap();
    let permit = tokio::time::timeout(std::time::Duration::from_secs(2), rpc.acquire_owned())
        .await
        .unwrap()
        .unwrap();
    let recovered_pending = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        pending.clone().acquire_owned(),
    )
    .await
    .unwrap()
    .unwrap();
    drop(recovered_pending);
    assert_eq!(pending.available_permits(), 1);
    assert!(flights.lock().unwrap().is_empty());
    assert!(with_store_value(state, |store| store
        .entity("session:after-canceled-store-wait"))
    .await
    .unwrap()
    .is_some());
    drop(permit);
}

#[tokio::test]
async fn retained_receipt_reconciliation_is_pure_and_has_no_relaunch_authority() {
    // This narrow driver primitive test uses a real canonical retained record;
    // paid-phase pause/collection gates remain the Store/worker integration
    // fixtures. No fixture runtime or completed numerical result is fabricated.
    let t = tempfile::tempdir().unwrap();
    let state = state(t.path());
    let original = command("retained-before-pause");
    let create = original.clone();
    with_store_value(state.clone(), move |store| store.execute(&create))
        .await
        .unwrap();
    with_store_value(state.clone(), |store| {
        store.execute(&Envelope {
            schema_version: 2,
            command_id: "pause-before-reconciliation".into(),
            expected_head: None,
            preconditions: [("lab:control".into(), 0)].into_iter().collect(),
            command_type: "lab.pause".into(),
            payload: json!({"paused":true}),
        })
    })
    .await
    .unwrap();
    let before = with_store_value(state.clone(), |store| store.info())
        .await
        .unwrap();
    let lookup = original.clone();
    assert!(
        with_store_value(state.clone(), move |store| retained(store, &lookup))
            .await
            .unwrap()
            .is_some()
    );
    assert_eq!(
        with_store_value(state, |store| store.info()).await.unwrap(),
        before
    );
}

#[tokio::test(flavor = "current_thread")]
async fn canceled_commit_caller_cannot_skip_server_owned_post_commit_cleanup() {
    let t = tempfile::tempdir().unwrap();
    let state = state(t.path());
    let (entered, started) = oneshot::channel();
    let (release, waiting) = std::sync::mpsc::sync_channel(1);
    let (cleaned, cleanup_done) = oneshot::channel();
    let cleanup = Arc::new(AtomicUsize::new(0));
    let flag = cleanup.clone();
    let selected = state.clone();
    let caller = tokio::spawn(server_owned(async move {
        let receipt = with_store_value(selected, move |store| {
            let _ = entered.send(());
            waiting.recv().map_err(|_| unavailable())?;
            store.execute(&command("commit-finished-after-caller-loss"))
        })
        .await
        .map_err(|e| e.0)?;
        flag.fetch_add(1, Ordering::SeqCst);
        let _ = cleaned.send(());
        Ok(receipt)
    }));
    started.await.unwrap();
    caller.abort();
    assert!(caller.await.unwrap_err().is_cancelled());
    release.send(()).unwrap();
    cleanup_done.await.unwrap();
    assert_eq!(cleanup.load(Ordering::SeqCst), 1);
    assert!(with_store_value(state, |store| store
        .entity("session:commit-finished-after-caller-loss"))
    .await
    .unwrap()
    .is_some());
}

#[cfg(feature = "activation-test-fixtures")]
#[test]
fn explicit_fixture_verifier_cannot_be_promoted_to_a_production_owner_driver() {
    let target = remote::Target {
        sender_config_sha256: "1".repeat(64),
        deployment_sha256: "2".repeat(64),
        function_id: String::new(),
        sandbox: Some(remote::SandboxTargetV1 {
            app_id: "ap-fixture".into(),
            image_id: "im-fixture".into(),
            definition_sha256: "3".repeat(64),
            resource_profile_sha256: "4".repeat(64),
            lifetime_seconds: 30,
            network_policy_sha256: "5".repeat(64),
        }),
        worker_release_sha256: "6".repeat(64),
        image_manifest_sha256: "7".repeat(64),
        resource_profile_sha256: "4".repeat(64),
        output_checker_sha256: "8".repeat(64),
        resource_class: ex::ResourceClass::Cpu,
        outputs: vec![remote::OutputSlot {
            slot: "full_result".into(),
            maximum_bytes: 1024,
            required_on_success: true,
        }],
    };
    let fixture = FixedWorkerVerifier::test_sandbox_fixture(&target, &"9".repeat(64)).unwrap();
    assert!(SandboxOwnerDriver::new(Arc::new(fixture)).is_err());
}

#[tokio::test(flavor = "current_thread")]
async fn source_checker_wait_is_outside_store_and_actual_pause_invalidates_prepared_cas() {
    // Inert source-checker-like wait, with real Store writes and CAS. The
    // ordinary Envelope witness below is not a VerifiedSandboxBootstrap and
    // cannot mint one; actual bootstrap proof gates belong to the Store suite.
    let t = tempfile::tempdir().unwrap();
    let state = state(t.path());
    let (owner, capacity, rpc, _, _) = ownership();
    let prepared = phase_store(state.clone(), owner.clone(), capacity.clone(), |store| {
        let mut c = command("would-start-after-source-check");
        c.expected_head = Some(store.info()?.head);
        Ok(c)
    })
    .await
    .unwrap();
    let (entered, started) = oneshot::channel();
    let (release, waiting) = std::sync::mpsc::sync_channel(1);
    let source = tokio::spawn(outside_store(
        (owner.clone(), capacity.clone()),
        move || {
            let _ = entered.send(());
            waiting.recv().map_err(|_| unavailable())?;
            Ok(prepared)
        },
    ));
    started.await.unwrap();
    assert_eq!(rpc.available_permits(), 0);
    tokio::time::timeout(
        std::time::Duration::from_secs(2),
        with_store_value(state.clone(), |store| {
            store.execute(&Envelope {
                schema_version: 2,
                command_id: "pause-during-source-check".into(),
                expected_head: None,
                preconditions: [("lab:control".into(), 0)].into_iter().collect(),
                command_type: "lab.pause".into(),
                payload: json!({"paused":true}),
            })
        }),
    )
    .await
    .unwrap()
    .unwrap();
    // The same real writer remains available for unrelated owner state too.
    with_store_value(state.clone(), |store| {
        store.execute(&command("during-source-check"))
    })
    .await
    .unwrap();
    let before_consume = with_store_value(state.clone(), |store| store.info())
        .await
        .unwrap();
    release.send(()).unwrap();
    let witness = source.await.unwrap().unwrap();
    assert!(
        phase_store(state.clone(), owner, capacity, move |store| store
            .execute(&witness))
        .await
        .is_err()
    );
    assert_eq!(
        with_store_value(state.clone(), |store| store.info())
            .await
            .unwrap(),
        before_consume
    );
    assert!(with_store_value(state, |store| store
        .entity("session:would-start-after-source-check"))
    .await
    .unwrap()
    .is_none());
    assert_eq!(rpc.available_permits(), 1);
}
