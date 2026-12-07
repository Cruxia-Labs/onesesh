//! Actual Router/Store effects using an explicitly simulated worker channel.
//! Opaque generated payloads establish HTTP custody/lifecycle, not training,
//! provider origin, TLS, model validity, billing or production qualification.
use super::*;
use axum::http::Request;
use http_body_util::BodyExt;
use lab_core::{execution as ex, remote};
use lab_store::{
    execution::ExecutionAdmission,
    remote::{EmbeddingReport, OwnedDispatch, RemoteAdapterBinding, RemoteStartAdmission},
    scientific::ScientificAdmission,
    worker_gate::{OwnedRemoteOutput, WorkerLaunch},
};
use std::future::Future;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use tower::ServiceExt;

const GENERATION: &str = "remote-worker-http-fixture";
const OWNER: &str = "owner-http-fixture-key-which-is-not-a-worker-capability";
const CAPABILITY: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
const RELEASE: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn envelope(store: &Store, id: &str, kind: &str, payload: Value, keys: &[&str]) -> Envelope {
    Envelope {
        schema_version: 2,
        command_id: id.into(),
        expected_head: None,
        preconditions: keys
            .iter()
            .map(|k| {
                (
                    (*k).into(),
                    store.entity(k).unwrap().map_or(0, |v| v.version),
                )
            })
            .collect(),
        command_type: kind.into(),
        payload,
    }
}
fn ordinary(store: &mut Store, id: &str, kind: &str, payload: Value, keys: &[&str]) {
    let c = envelope(store, id, kind, payload, keys);
    store.execute(&c).unwrap();
}
fn perform(store: &mut Store, c: &Envelope) {
    match store.execution_admission(c).unwrap() {
        ExecutionAdmission::Pending(s) => {
            let p = s.verify().unwrap();
            store.execute_execution(p).unwrap();
        }
        ExecutionAdmission::Retained(_) => panic!("fresh fixture command expected"),
    }
}
fn retain_json(store: &Store, value: Value) -> String {
    store
        .artifacts()
        .put(&lab_core::canonical_record_bytes(&value).unwrap())
        .unwrap()
        .sha256
}
fn reference(raw: &[u8]) -> remote::ObjectRef {
    remote::ObjectRef {
        sha256: sagrada_lab::sha256(raw),
        size_bytes: raw.len() as u64,
    }
}
fn grant(store: &mut Store, id: &str, hash: &str) {
    let key = format!("scientific_grant:{id}");
    let c = envelope(
        store,
        &format!("grant-{id}"),
        "science.grant",
        json!({"grant_id":id,"investigation_id":"i","artifact_sha256":hash,"active":true}),
        &[&key],
    );
    match store.scientific_admission(&c).unwrap() {
        ScientificAdmission::Pending(s) => {
            let p = s.verify().unwrap();
            store.execute_scientific(p).unwrap();
        }
        _ => panic!("fresh fixture grant"),
    }
}

struct Fixture {
    store: Store,
    consumed_command: Envelope,
    transport: remote::Instrument,
    identity: core::WorkerIdentity,
}
impl Fixture {
    fn new(root: &Path) -> Self {
        let mut store = Store::create(&root.join("lab.db"), GENERATION).unwrap();
        ordinary(
            &mut store,
            "s",
            "session.create",
            json!({"session_id":"s"}),
            &[],
        );
        ordinary(
            &mut store,
            "i",
            "investigation.create",
            json!({"session_id":"s","investigation_id":"i","question":"Bounded HTTP worker lifecycle fixture"}),
            &[],
        );
        ordinary(
            &mut store,
            "plan",
            "plan.accept",
            json!({"investigation_id":"i","plan_sha256":"a".repeat(64)}),
            &["investigation:i"],
        );
        ordinary(
            &mut store,
            "mode",
            "investigation.mode",
            json!({"investigation_id":"i","mode":"execution"}),
            &["investigation:i"],
        );
        let data = b"inert generated training bytes";
        let checkpoint = b"inert generated checkpoint bytes";
        let data_sha = store.artifacts().put(data).unwrap().sha256;
        let checkpoint_sha = store.artifacts().put(checkpoint).unwrap().sha256;
        let tiny = lab_core::tiny::TinyInstrument {
            schema_version: 1,
            profile: lab_core::tiny::PROFILE.into(),
            adapter_release_sha256: RELEASE.into(),
            timeout_seconds: 30,
            inputs: vec![
                lab_core::tiny::TinyInput {
                    role: "training_data".into(),
                    artifact_sha256: data_sha.clone(),
                    size_bytes: data.len() as u64,
                    grant_id: "training".into(),
                },
                lab_core::tiny::TinyInput {
                    role: "checkpoint".into(),
                    artifact_sha256: checkpoint_sha.clone(),
                    size_bytes: checkpoint.len() as u64,
                    grant_id: "checkpoint".into(),
                },
            ],
            outputs: ["adapter_result", "local_checker", "manifest", "training"]
                .into_iter()
                .map(|slot| lab_core::tiny::TinyOutput {
                    slot: slot.into(),
                    maximum_bytes: 16384,
                    required_on_success: true,
                })
                .collect(),
        };
        let instrument = retain_json(&store, serde_json::to_value(&tiny).unwrap());
        let request_raw = serde_json::to_vec(
            &json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","files":[
            {"name":"training_data","path":"training_data.artifact","sha":data_sha},
            {"name":"checkpoint","path":"checkpoint.artifact","sha":checkpoint_sha}],
            "parameters":{"learning_rate":0.001,"updates":2}}),
        )
        .unwrap();
        let request = store.artifacts().put(&request_raw).unwrap().sha256;
        let spec = store
            .artifacts()
            .put(b"inert generated HTTP lifecycle specification")
            .unwrap()
            .sha256;
        for (id, hash) in [
            ("spec", &spec),
            ("instrument", &instrument),
            ("request", &request),
            ("training", &data_sha),
            ("checkpoint", &checkpoint_sha),
        ] {
            grant(&mut store, id, hash);
        }
        let launch = serde_json::to_vec(&WorkerLaunch {
            schema_version: 1,
            profile: "rust_remote_tiny_launch_v1".into(),
            authority_generation: GENERATION.into(),
            execution_id: "e".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            request_nonce: "7".repeat(64),
            request_sha256: request.clone(),
            tiny_instrument_sha256: instrument.clone(),
            adapter_release_sha256: RELEASE.into(),
            worker_release_sha256: "3".repeat(64),
            image_manifest_sha256: "4".repeat(64),
            capability: CAPABILITY.into(),
        })
        .unwrap();
        let prepared = b"inert generated transport bytes, not a Modal protobuf".to_vec();
        let transport: remote::Instrument = serde_json::from_value(json!({
            "schema_version":1,"profile":remote::PROFILE,"transport_profile":remote::TRANSPORT_PROFILE,
            "target":{"sender_config_sha256":"1".repeat(64),"deployment_sha256":"2".repeat(64),"function_id":"fu-fixture",
                "worker_release_sha256":"3".repeat(64),"image_manifest_sha256":"4".repeat(64),"resource_profile_sha256":"5".repeat(64),
                "output_checker_sha256":"6".repeat(64),"resource_class":"cpu","outputs":tiny.outputs},
            "specification_sha256":spec,"request_sha256":request,"reservation_nano_usd":100,
            "invocation":reference(&launch),"prepared_request":reference(&prepared),
        })).unwrap();
        let approval = retain_json(
            &store,
            json!({"schema_version":1,"budget_id":"b","ceiling_nano_usd":1000,"released_nano_usd":1000}),
        );
        let c = envelope(
            &store,
            "install",
            "authority.install",
            json!({"budget_id":"b","approval_sha256":approval}),
            &["budget:b"],
        );
        perform(&mut store, &c);
        let scope = retain_json(
            &store,
            json!({"schema_version":1,"investigation_id":"i","plan_sha256":"a".repeat(64),"budget_id":"b","entries":[{
            "specification_sha256":spec,"instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","maximum_reservation_nano_usd":100,
            "grant_ids":["spec","instrument","request","training","checkpoint"],"remote_tiny_transport":transport}]}),
        );
        let grants = [
            "scientific_grant:spec",
            "scientific_grant:instrument",
            "scientific_grant:request",
            "scientific_grant:training",
            "scientific_grant:checkpoint",
        ];
        let mut keys = vec!["execution_scope:scope", "investigation:i", "budget:b"];
        keys.extend(grants);
        let c = envelope(
            &store,
            "scope",
            "execution.scope_admit",
            json!({"scope_id":"scope","investigation_id":"i","scope_sha256":scope}),
            &keys,
        );
        perform(&mut store, &c);
        let mut keys = vec![
            "execution_scope:scope",
            "budget:b",
            "execution:e",
            "attempt:a",
        ];
        keys.extend(grants);
        let c = envelope(
            &store,
            "submit",
            "execution.submit",
            json!({"execution_id":"e","attempt_id":"a","scope_id":"scope","specification_sha256":spec,
            "instrument_sha256":instrument,"request_sha256":request,"resource_class":"cpu","reservation_nano_usd":100,"replication_of":null}),
            &keys,
        );
        perform(&mut store, &c);
        let c = envelope(
            &store,
            "claim",
            "attempt.claim",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a"],
        );
        perform(&mut store, &c);
        let c = envelope(
            &store,
            "consume",
            "attempt.consume_start",
            json!({"attempt_id":"a","worker_id":"w"}),
            &["attempt:a", "remote_tiny_dispatch:a"],
        );
        let consumed_command = c.clone();
        let proof = match store.execution_admission(&c).unwrap() {
            ExecutionAdmission::Pending(s) => s.verify().unwrap(),
            _ => panic!(),
        };
        let adapter = RemoteAdapterBinding::unqualified_embedding(&transport).unwrap();
        let permit = match store
            .consume_remote_tiny_start(
                proof,
                Some(&adapter),
                OwnedDispatch {
                    invocation: launch,
                    prepared_request: prepared,
                },
            )
            .unwrap()
        {
            RemoteStartAdmission::Fresh { permit, .. } => permit,
            _ => panic!(),
        };
        let private_root = root.join("lab.db.provider-private");
        let observed = permit.invoke(&adapter,move |invocation| {
            let private = lab_artifacts::ArtifactStore::open(&private_root).unwrap();
            let request = serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_modal_send_ipc_v1","exchange_nonce":"c".repeat(64),
                "authority_generation":GENERATION,"consumption_command_id":"consume","consumption_sequence":invocation.ticket.consumption_sequence,
                "attempt_id":"a","worker_id":"w","deadline_monotonic_ns":2,"prepared_request_base64":STANDARD.encode(&invocation.prepared_request_bytes),
                "invocation_base64":STANDARD.encode(&invocation.invocation_bytes)})).unwrap();
            let req = private.put(&request).unwrap();
            let ack = b"inert raw ACK; explicitly simulated origin";
            let response = serde_json::to_vec(&json!({"schema_version":1,"profile":"rust_modal_send_result_ipc_v1","exchange_nonce":"c".repeat(64),
                "request_sha256":sagrada_lab::sha256(&invocation.prepared_request_bytes),"state":"accepted","reason":"single_input_acknowledged",
                "call_id":"fc-fixture","input_id":"in-fixture","raw_ack_base64":STANDARD.encode(ack),"raw_ack_sha256":sagrada_lab::sha256(ack),"raw_ack_size":ack.len()})).unwrap();
            let mut frame = (response.len() as u32).to_be_bytes().to_vec(); frame.extend(response);
            let response = private.put(&frame).unwrap(); let ack = private.put(ack).unwrap();
            let raw = lab_core::canonical_record_bytes(&json!({"schema_version":1,"profile":"rust_modal_sidecar_original_v1",
                "wire_request":{"sha256":req.sha256,"size_bytes":req.bytes},"wire_response":{"sha256":response.sha256,"size_bytes":response.bytes},
                "raw_ack":{"sha256":ack.sha256,"size_bytes":ack.bytes},"expected_peer":{"pid":1,"uid":1,"gid":1},"observed_peer":{"pid":1,"uid":1,"gid":1},
                "request_bytes_written":request.len()+4,"io_outcome":"response_complete","observed_monotonic_ns":1,
                "diagnostic_code":"modal_sidecar_ack_unqualified","external_outcome":"unknown"})).unwrap();
            Ok(EmbeddingReport {raw_response:raw,diagnostic_code:"modal_sidecar_ack_unqualified".into()})
        }).unwrap();
        let c = envelope(
            &store,
            "observe",
            "remote_tiny.observe",
            json!({"attempt_id":"a","observation_id":"o"}),
            &["remote_tiny_observation:o"],
        );
        store.record_remote_tiny_observation(&c, observed).unwrap();
        let verifier = FixedWorkerVerifier::test_fixture(&transport.target, RELEASE).unwrap();
        let c = envelope(
            &store,
            "ack",
            "remote_tiny.ack_bind",
            json!({"attempt_id":"a","observation_id":"o"}),
            &["remote_tiny_observation:o", "remote_tiny_ack:a"],
        );
        store.bind_remote_tiny_ack(&c, &verifier).unwrap();
        let identity = core::WorkerIdentity {
            schema_version: 1,
            profile: "rust_remote_tiny_worker_identity_v1".into(),
            authority_generation: GENERATION.into(),
            execution_id: "e".into(),
            attempt_id: "a".into(),
            worker_id: "w".into(),
            worker_instance_id: "worker-instance".into(),
            call_id: "fc-fixture".into(),
            input_id: "in-fixture".into(),
            sandbox: None,
            request_nonce: "7".repeat(64),
        };
        store.verify().unwrap();
        Self {
            store,
            consumed_command,
            transport,
            identity,
        }
    }
    fn router(self, available: bool) -> Router {
        let ingress = if available {
            RemoteWorkerIngress::test_fixture(
                FixedWorkerVerifier::test_fixture(&self.transport.target, RELEASE).unwrap(),
            )
        } else {
            RemoteWorkerIngress::unavailable()
        };
        crate::router_with_remote_worker_adapter(
            self.store,
            OWNER.into(),
            None,
            None,
            None,
            None,
            None,
            ingress,
        )
        .unwrap()
    }
}
async fn request(
    app: &Router,
    method: &str,
    path: &str,
    identity: &core::WorkerIdentity,
    bearer: &str,
    raw: Vec<u8>,
    headers: &[(&str, &str)],
) -> Response {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {bearer}"))
        .header(
            IDENTITY,
            STANDARD.encode(
                lab_core::canonical_record_bytes(&serde_json::to_value(identity).unwrap()).unwrap(),
            ),
        );
    if method != "GET" {
        builder = builder
            .header(
                CONTENT_TYPE,
                if method == "PUT" {
                    "application/octet-stream"
                } else {
                    "application/json"
                },
            )
            .header(CONTENT_LENGTH, raw.len().to_string());
    }
    for (key, value) in headers {
        builder = builder.header(*key, *value);
    }
    app.clone()
        .oneshot(builder.body(Body::from(raw)).unwrap())
        .await
        .unwrap()
}
// Unlike request(), this helper replaces the generated Content-Length instead
// of appending another header. It also records actual body-frame consumption;
// the in-process fixture does not claim HTTP socket/parser qualification.
async fn request_with_single_length(
    app: &Router,
    method: &str,
    path: &str,
    identity: &core::WorkerIdentity,
    raw: Vec<u8>,
    declared: usize,
    headers: &[(&str, &str)],
) -> (Response, usize) {
    let actual = raw.len();
    let frames = Arc::new(AtomicUsize::new(0));
    let observed = frames.clone();
    let body = Body::new(Body::from(raw).map_frame(move |frame| {
        observed.fetch_add(1, Ordering::SeqCst);
        frame
    }));
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(AUTHORIZATION, format!("Bearer {CAPABILITY}"))
        .header(
            IDENTITY,
            STANDARD.encode(
                lab_core::canonical_record_bytes(&serde_json::to_value(identity).unwrap()).unwrap(),
            ),
        )
        .header(
            CONTENT_TYPE,
            if method == "PUT" {
                "application/octet-stream"
            } else {
                "application/json"
            },
        )
        .header(CONTENT_LENGTH, actual.to_string());
    for (key, value) in headers {
        builder = builder.header(*key, *value);
    }
    let mut request = builder.body(body).unwrap();
    request
        .headers_mut()
        .insert(CONTENT_LENGTH, declared.to_string().parse().unwrap());
    assert_eq!(request.headers().get_all(CONTENT_LENGTH).iter().count(), 1);
    let response = app.clone().oneshot(request).await.unwrap();
    (response, frames.load(Ordering::SeqCst))
}
async fn value(response: Response) -> Value {
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}
async fn info(app: &Router) -> Value {
    value(
        app.clone()
            .oneshot(
                Request::builder()
                    .uri("/v2/info")
                    .header(AUTHORIZATION, format!("Bearer {OWNER}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap(),
    )
    .await
}
async fn owner_entity_version(app: &Router, key: &str) -> u64 {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v2/entities/{key}"))
                .header(AUTHORIZATION, format!("Bearer {OWNER}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    // The first lab.pause creates lab:control. Its absent-entity version is
    // zero under the actual command contract; do not fabricate that entity.
    if response.status() == StatusCode::NOT_FOUND {
        return 0;
    }
    assert_eq!(response.status(), StatusCode::OK);
    value(response).await["version"].as_u64().unwrap()
}
async fn prepare_request(app: &Router, identity: &core::WorkerIdentity) -> Value {
    let r = request(
        app,
        "POST",
        "/v1/remote-worker/prepare",
        identity,
        CAPABILITY,
        lab_core::canonical_record_bytes(&serde_json::to_value(identity).unwrap()).unwrap(),
        &[],
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    value(r).await
}
async fn start_request(app: &Router, identity: &core::WorkerIdentity, preparation: &str) -> Value {
    let mut body = serde_json::to_value(identity).unwrap();
    body["preparation_id"] = json!(preparation);
    body["start_nonce"] = json!("8".repeat(64));
    let r = request(
        app,
        "POST",
        "/v1/remote-worker/start",
        identity,
        CAPABILITY,
        lab_core::canonical_record_bytes(&body).unwrap(),
        &[(PREPARATION, preparation)],
    )
    .await;
    assert_eq!(r.status(), StatusCode::OK);
    value(r).await
}

#[tokio::test]
async fn worker_key_is_separate_owner_json_and_unqualified_defaults_never_authorize() {
    let t = tempfile::tempdir().unwrap();
    let f = Fixture::new(t.path());
    let identity = f.identity.clone();
    let app = f.router(true);
    let before = info(&app).await;
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/remote-worker/ready",
            &identity,
            OWNER,
            vec![],
            &[]
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/remote-worker/ready",
            &identity,
            &"e".repeat(64),
            vec![],
            &[]
        )
        .await
        .status(),
        StatusCode::UNAUTHORIZED
    );
    let owner_route = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2/info")
                .header(AUTHORIZATION, format!("Bearer {CAPABILITY}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(owner_route.status(), StatusCode::UNAUTHORIZED);
    let mut body = serde_json::to_value(&identity).unwrap();
    body["accepted_ack"] = json!(true);
    assert_eq!(
        request(
            &app,
            "POST",
            "/v1/remote-worker/prepare",
            &identity,
            CAPABILITY,
            serde_json::to_vec(&body).unwrap(),
            &[]
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(info(&app).await, before);
    let t2 = tempfile::tempdir().unwrap();
    let f = Fixture::new(t2.path());
    let identity = f.identity.clone();
    let app = f.router(false);
    let before = info(&app).await;
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/remote-worker/ready",
            &identity,
            CAPABILITY,
            vec![],
            &[]
        )
        .await
        .status(),
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(info(&app).await, before);
}

#[tokio::test]
async fn exact_preparation_and_reads_are_pure_and_repeated_start_never_reissues_grant() {
    let t = tempfile::tempdir().unwrap();
    let f = Fixture::new(t.path());
    let identity = f.identity.clone();
    let app = f.router(true);
    let ready = value(
        request(
            &app,
            "GET",
            "/v1/remote-worker/ready",
            &identity,
            CAPABILITY,
            vec![],
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(ready["profile"], "rust_remote_tiny_ready_v1");
    assert_eq!(ready["state"], "ready");
    assert_eq!(ready.as_object().unwrap().len(), 11);
    let prep = prepare_request(&app, &identity).await;
    let preparation = prep["preparation_id"].as_str().unwrap();
    let before = info(&app).await;
    assert_eq!(prepare_request(&app, &identity).await, prep);
    assert_eq!(info(&app).await, before);
    let context_response = request(
        &app,
        "GET",
        "/v1/remote-worker/context",
        &identity,
        CAPABILITY,
        vec![],
        &[(PREPARATION, preparation)],
    )
    .await;
    assert_eq!(context_response.status(), StatusCode::OK);
    let raw = context_response
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(sagrada_lab::sha256(&raw), prep["context_sha256"]);
    assert_eq!(raw.len() as u64, prep["context_size_bytes"]);
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/remote-worker/input/confirmation_data",
            &identity,
            CAPABILITY,
            vec![],
            &[(PREPARATION, preparation)]
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    for role in ["request", "training_data", "checkpoint"] {
        let r = request(
            &app,
            "GET",
            &format!("/v1/remote-worker/input/{role}"),
            &identity,
            CAPABILITY,
            vec![],
            &[(PREPARATION, preparation)],
        )
        .await;
        assert_eq!(r.status(), StatusCode::OK);
    }
    assert_eq!(info(&app).await, before);
    let grant = start_request(&app, &identity, preparation).await;
    assert_eq!(grant["profile"], "rust_remote_tiny_compute_grant_v1");
    assert!(grant["lease_duration_ns"].as_u64().unwrap() > 0);
    let after = info(&app).await;
    let mut body = serde_json::to_value(&identity).unwrap();
    body["preparation_id"] = json!(preparation);
    body["start_nonce"] = json!("8".repeat(64));
    let duplicate = request(
        &app,
        "POST",
        "/v1/remote-worker/start",
        &identity,
        CAPABILITY,
        serde_json::to_vec(&body).unwrap(),
        &[(PREPARATION, preparation)],
    )
    .await;
    assert_eq!(duplicate.status(), StatusCode::CONFLICT);
    assert_eq!(info(&app).await, after);
    let ready = value(
        request(
            &app,
            "GET",
            "/v1/remote-worker/ready",
            &identity,
            CAPABILITY,
            vec![],
            &[],
        )
        .await,
    )
    .await;
    assert_eq!(ready["state"], "refused");
    assert!(ready.get("compute_nonce").is_none());
    assert_eq!(info(&app).await, after);
}

fn result_bundle(
    identity: &core::WorkerIdentity,
    context: &Value,
    grant: &Value,
) -> (Vec<u8>, Vec<u8>, Vec<OwnedRemoteOutput>) {
    let training = lab_core::canonical_record_bytes(
        &json!({"fixture":true,"completed_updates":2,"scientific_validity_established":false}),
    )
    .unwrap();
    let raw_manifest=lab_core::canonical_record_bytes(&json!({"schema_version":1,"backend":"tiny_revision_v1","operation":"train","complete":true,"error":null,
        "request_sha256":context["request"]["sha256"],"outputs":[{"name":"training","path":"training.json","sha256":sagrada_lab::sha256(&training),"size_bytes":training.len(),
        "media_type":"application/json","visibility":"evidence"}],"summary":{"fixture":true}})).unwrap();
    let input_hashes: BTreeMap<String, String> = context["tiny_instrument"]["inputs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| {
            (
                v["role"].as_str().unwrap().into(),
                v["artifact_sha256"].as_str().unwrap().into(),
            )
        })
        .collect();
    let checker=lab_core::canonical_record_bytes(&json!({"schema_version":1,"kind":"tiny_local_structure_v1","request_sha256":context["request"]["sha256"],
        "manifest_sha256":sagrada_lab::sha256(&raw_manifest),"input_sha256":input_hashes,"output_sha256":{"training":sagrada_lab::sha256(&training)},
        "structural_load_verified":true,"evaluation_binding_verified":false,"model_accepted":false,"scientific_validity_established":false})).unwrap();
    let mut outputs = vec![
        OwnedRemoteOutput {
            slot: "training".into(),
            bytes: training,
        },
        OwnedRemoteOutput {
            slot: "manifest".into(),
            bytes: raw_manifest.clone(),
        },
        OwnedRemoteOutput {
            slot: "local_checker".into(),
            bytes: checker,
        },
    ];
    let artifacts:Vec<_>=outputs.iter().map(|o|json!({"name":o.slot,"sha256":sagrada_lab::sha256(&o.bytes),"size_bytes":o.bytes.len(),"media_type":"application/json","visibility":"evidence"})).collect();
    let numerical = json!({"schema_version":1,"profile":"rust_remote_tiny_numerical_report_v1","execution_binding":context["execution_binding"],"request_sha256":context["request"]["sha256"],
        "release_sha256":RELEASE,"manifest_sha256":sagrada_lab::sha256(&raw_manifest),"outcome":"completed","diagnostic_code":null,
        "child_started":true,"child_reaped":true,"checker_started":true,"checker_reaped":true,"structural_load_verified":true,"output_manifest_verified":true,
        "model_accepted":false,"scientific_validity_established":false,"elapsed_ns":1,"external_cost_known":false,"artifacts":artifacts});
    let numerical_raw = lab_core::canonical_record_bytes(&numerical).unwrap();
    let mut adapter = numerical;
    adapter.as_object_mut().unwrap().remove("profile");
    adapter["kind"] = json!("tiny_remote_adapter_result_v1");
    adapter["original_result_sha256"] = json!(sagrada_lab::sha256(&numerical_raw));
    outputs.push(OwnedRemoteOutput {
        slot: "adapter_result".into(),
        bytes: lab_core::canonical_record_bytes(&adapter).unwrap(),
    });
    // The manifest binds the complete closure in canonical slot order. Store
    // independently sorts actual full-byte bindings before exact comparison.
    outputs.sort_by(|a, b| a.slot.cmp(&b.slot));
    let refs:Vec<_>=outputs.iter().map(|o|json!({"slot":o.slot,"artifact_sha256":sagrada_lab::sha256(&o.bytes),"size_bytes":o.bytes.len()})).collect();
    let manifest = json!({"schema_version":1,"profile":"rust_remote_tiny_result_v1","identity":identity,"preparation_id":grant["preparation_id"],
        "start_nonce":grant["start_nonce"],"compute_nonce":grant["compute_nonce"],"request_sha256":context["request"]["sha256"],
        "tiny_instrument_sha256":context["tiny_instrument_sha256"],"adapter_release_sha256":RELEASE,"outcome":"completed","outputs":refs,"diagnostic_code":null,
        "numerical_report":reference(&numerical_raw)});
    (
        lab_core::canonical_record_bytes(&manifest).unwrap(),
        numerical_raw,
        outputs,
    )
}

#[tokio::test]
async fn full_staged_result_collects_after_pause_with_owned_get_only_recovery_and_unknown_cost() {
    let t = tempfile::tempdir().unwrap();
    let f = Fixture::new(t.path());
    let identity = f.identity.clone();
    let target = f.transport.target.clone();
    let app = f.router(true);
    let prep = prepare_request(&app, &identity).await;
    let preparation = prep["preparation_id"].as_str().unwrap();
    let context = value(
        request(
            &app,
            "GET",
            "/v1/remote-worker/context",
            &identity,
            CAPABILITY,
            vec![],
            &[(PREPARATION, preparation)],
        )
        .await,
    )
    .await;
    let grant = start_request(&app, &identity, preparation).await;
    let nonce = grant["compute_nonce"].as_str().unwrap();
    let (manifest, numerical, outputs) = result_bundle(&identity, &context, &grant);
    let info_before_pause = info(&app).await;
    let version = owner_entity_version(&app, "lab:control").await;
    let pause = json!({"schema_version":2,"command_id":"pause-after-compute","preconditions":{"lab:control":version},"type":"lab.pause","payload":{"paused":true}});
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v2/commands")
                .header(AUTHORIZATION, format!("Bearer {OWNER}"))
                .header(CONTENT_TYPE, "application/json")
                .body(Body::from(serde_json::to_vec(&pause).unwrap()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_ne!(info(&app).await, info_before_pause);
    for output in &outputs {
        let path = format!("/v1/remote-worker/output/{}", output.slot);
        let sha = sagrada_lab::sha256(&output.bytes);
        let headers = [
            (PREPARATION, preparation),
            (COMPUTE_NONCE, nonce),
            (ARTIFACT, sha.as_str()),
        ];
        let response = request(
            &app,
            "PUT",
            &path,
            &identity,
            CAPABILITY,
            output.bytes.clone(),
            &headers,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        drop(response); // Lost successful caller response.
        let after = info(&app).await;
        let ack = value(
            request(
                &app,
                "GET",
                &path,
                &identity,
                CAPABILITY,
                vec![],
                &headers[..2],
            )
            .await,
        )
        .await;
        assert_eq!(ack["artifact_sha256"], sha);
        assert_eq!(ack["stored"], true);
        assert_eq!(ack["accepted"], false);
        assert_eq!(info(&app).await, after);
        assert_eq!(
            request(
                &app,
                "PUT",
                &path,
                &identity,
                CAPABILITY,
                output.bytes.clone(),
                &headers
            )
            .await
            .status(),
            StatusCode::OK
        );
        assert_eq!(info(&app).await, after);
    }
    let complete = json!({"schema_version":1,"profile":"rust_remote_tiny_completion_request_v1","identity":identity,"preparation_id":preparation,"compute_nonce":nonce,
        "result_manifest_base64":STANDARD.encode(&manifest),"numerical_report_base64":STANDARD.encode(&numerical)});
    let headers = [(PREPARATION, preparation), (COMPUTE_NONCE, nonce)];
    let r = request(
        &app,
        "POST",
        "/v1/remote-worker/complete",
        &identity,
        CAPABILITY,
        serde_json::to_vec(&complete).unwrap(),
        &headers,
    )
    .await;
    let completion_status = r.status();
    let ack = value(r).await;
    assert_eq!(
        completion_status,
        StatusCode::OK,
        "fixture completion response: {ack}",
    );
    assert_eq!(ack["evidence_complete"], true);
    assert_eq!(ack["result_sha256"], sagrada_lab::sha256(&manifest));
    assert_eq!(ack["settled"], false);
    assert_eq!(ack["reservation_released"], false);
    let after = info(&app).await;
    assert_eq!(
        value(
            request(
                &app,
                "GET",
                "/v1/remote-worker/complete",
                &identity,
                CAPABILITY,
                vec![],
                &headers
            )
            .await
        )
        .await,
        ack
    );
    assert_eq!(
        value(
            request(
                &app,
                "POST",
                "/v1/remote-worker/complete",
                &identity,
                CAPABILITY,
                serde_json::to_vec(&complete).unwrap(),
                &headers
            )
            .await
        )
        .await,
        ack
    );
    assert_eq!(info(&app).await, after);
    // The old Router owns the sole writer. Drop its complete service state
    // before reopening; recovery never bypasses that ownership fence.
    drop(app);
    let store = Store::open(&t.path().join("lab.db"), GENERATION).unwrap();
    store.verify().unwrap();
    let execution: ex::ExecutionData =
        serde_json::from_value(store.entity("execution:e").unwrap().unwrap().data).unwrap();
    assert_eq!(execution.ledger.nominal_reservation().get(), 100);
    assert_eq!(execution.ledger.attempts()[0].known_cost(), None);
    let app = crate::router_with_remote_worker_adapter(
        store,
        OWNER.into(),
        None,
        None,
        None,
        None,
        None,
        RemoteWorkerIngress::test_fixture(
            FixedWorkerVerifier::test_fixture(&target, RELEASE).unwrap(),
        ),
    )
    .unwrap();
    let restart_head = info(&app).await;
    assert_eq!(restart_head, after);
    assert_eq!(
        value(
            request(
                &app,
                "GET",
                "/v1/remote-worker/complete",
                &identity,
                CAPABILITY,
                vec![],
                &headers,
            )
            .await,
        )
        .await,
        ack,
    );
    for output in &outputs {
        let status = value(
            request(
                &app,
                "GET",
                &format!("/v1/remote-worker/output/{}", output.slot),
                &identity,
                CAPABILITY,
                vec![],
                &headers,
            )
            .await,
        )
        .await;
        assert_eq!(
            status["artifact_sha256"],
            sagrada_lab::sha256(&output.bytes)
        );
        assert_eq!(status["stored"], true);
        assert_eq!(status["settled"], false);
    }
    assert_eq!(info(&app).await, restart_head);
}

#[tokio::test]
async fn forged_identity_duplicate_headers_or_excessive_body_cannot_change_state() {
    let t = tempfile::tempdir().unwrap();
    let f = Fixture::new(t.path());
    let identity = f.identity.clone();
    let app = f.router(true);
    let before = info(&app).await;
    let raw = lab_core::canonical_record_bytes(&serde_json::to_value(&identity).unwrap()).unwrap();
    let encoded = STANDARD.encode(&raw);
    let r = request(
        &app,
        "GET",
        "/v1/remote-worker/ready",
        &identity,
        CAPABILITY,
        vec![],
        &[(IDENTITY, &encoded)],
    )
    .await;
    assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    // request() already sets Content-Length. This retained case proves refusal
    // of a duplicate length header, not a sole oversized declaration.
    let r = request(
        &app,
        "POST",
        "/v1/remote-worker/prepare",
        &identity,
        CAPABILITY,
        raw,
        &[(CONTENT_LENGTH.as_str(), "16777217")],
    )
    .await;
    assert_eq!(r.status(), StatusCode::BAD_REQUEST);
    let mut wrong = identity.clone();
    wrong.call_id = "fc-other".into();
    assert_eq!(
        request(
            &app,
            "GET",
            "/v1/remote-worker/ready",
            &wrong,
            CAPABILITY,
            vec![],
            &[]
        )
        .await
        .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(info(&app).await, before);
}

#[tokio::test]
async fn unique_declared_and_actual_body_bounds_are_enforced_without_mutation() {
    let t = tempfile::tempdir().unwrap();
    let f = Fixture::new(t.path());
    let identity = f.identity.clone();
    let app = f.router(true);
    let preparation = prepare_request(&app, &identity).await;
    let prep = preparation["preparation_id"].as_str().unwrap();
    let grant = start_request(&app, &identity, prep).await;
    let nonce = grant["compute_nonce"].as_str().unwrap();
    let identity_raw =
        lab_core::canonical_record_bytes(&serde_json::to_value(&identity).unwrap()).unwrap();
    let small_binary = b"generated refused output bytes";
    let artifact = sagrada_lab::sha256(small_binary);
    let binary_headers = [
        (PREPARATION, prep),
        (COMPUTE_NONCE, nonce),
        (ARTIFACT, artifact.as_str()),
    ];
    let before = info(&app).await;

    // A unique excessive declaration must be refused before polling even one
    // body frame. These are separate from the retained duplicate-header test.
    for (method, path, raw, declared, headers) in [
        (
            "POST",
            "/v1/remote-worker/prepare",
            identity_raw.clone(),
            MAX_CONTROL + 1,
            &[][..],
        ),
        (
            "PUT",
            "/v1/remote-worker/output/training",
            small_binary.to_vec(),
            MAX_BYTES + 1,
            &binary_headers[..],
        ),
    ] {
        let (response, frames) =
            request_with_single_length(&app, method, path, &identity, raw, declared, headers).await;
        let status = response.status();
        let diagnostic = value(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{diagnostic}");
        assert_eq!(diagnostic["error"], "invalid");
        assert_eq!(diagnostic["message"], "remote worker body type or bound");
        assert_eq!(frames, 0, "oversized declaration polled a body frame");
        assert_eq!(info(&app).await, before);
    }

    // Actual bodies exceed each extractor bound even though their one length
    // header is permitted. Allocate one case at a time, never above 16 MiB + 1.
    for (method, path, maximum, headers) in [
        ("POST", "/v1/remote-worker/prepare", MAX_CONTROL, &[][..]),
        (
            "PUT",
            "/v1/remote-worker/output/training",
            MAX_BYTES,
            &binary_headers[..],
        ),
    ] {
        let (response, _) = request_with_single_length(
            &app,
            method,
            path,
            &identity,
            vec![b'x'; maximum + 1],
            maximum,
            headers,
        )
        .await;
        let status = response.status();
        let diagnostic = value(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{diagnostic}");
        assert_eq!(
            diagnostic["message"],
            "remote worker body unavailable or excessive",
        );
        assert_eq!(info(&app).await, before);
    }

    // A uniquely declared allowed length must also equal actual received bytes.
    // Both shorter and extra actual bodies are checked on each mutation type.
    for (method, path, raw, headers) in [
        ("POST", "/v1/remote-worker/prepare", identity_raw, &[][..]),
        (
            "PUT",
            "/v1/remote-worker/output/training",
            small_binary.to_vec(),
            &binary_headers[..],
        ),
    ] {
        for declared in [raw.len() - 1, raw.len() + 1] {
            let (response, frames) = request_with_single_length(
                &app,
                method,
                path,
                &identity,
                raw.clone(),
                declared,
                headers,
            )
            .await;
            let status = response.status();
            let diagnostic = value(response).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{diagnostic}");
            assert_eq!(diagnostic["error"], "invalid");
            assert_eq!(diagnostic["message"], "remote worker body length differs");
            assert!(frames > 0, "length mismatch did not examine actual bytes");
            assert_eq!(info(&app).await, before);
        }
    }
}

#[tokio::test]
async fn sandbox_v2_uri_identity_and_reply_versions_are_closed_without_old_ids() {
    // Deliberately reuse a V1 admitted Store only for version rejection. This
    // does not claim a Sandbox create/task/bootstrap or production channel.
    let t = tempfile::tempdir().unwrap();
    let f = Fixture::new(t.path());
    let v1 = f.identity.clone();
    let mut v2 = v1.clone();
    v2.schema_version = 2;
    v2.profile = "rust_remote_tiny_worker_identity_v2".into();
    v2.call_id.clear();
    v2.input_id.clear();
    v2.sandbox = Some(core::SandboxIdentityV1 {
        sandbox_id: "sb-fixture".into(),
        task_id: "ta-fixture".into(),
    });
    let encoded = serde_json::to_value(&v2).unwrap();
    assert!(encoded.get("call_id").is_none());
    assert!(encoded.get("input_id").is_none());
    assert_eq!(
        encoded["sandbox"],
        json!({"sandbox_id":"sb-fixture","task_id":"ta-fixture"})
    );
    let normalized: core::WorkerIdentity = serde_json::from_value(encoded.clone()).unwrap();
    assert_eq!(normalized, v2);
    let ready =
        value(wire(&v2, "rust_remote_tiny_ready_v1", json!({"state":"pending"})).unwrap()).await;
    assert_eq!(ready["schema_version"], 2);
    assert_eq!(ready["profile"], "rust_remote_tiny_ready_v2");
    assert!(ready.get("call_id").is_none() && ready.get("input_id").is_none());
    let app = f.router(true);
    let before = info(&app).await;
    for old_name in ["call_id", "input_id"] {
        let mut explicit_empty = encoded.clone();
        explicit_empty[old_name] = json!("");
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/v2/remote-worker/ready")
                    .header(AUTHORIZATION, format!("Bearer {CAPABILITY}"))
                    .header(
                        IDENTITY,
                        STANDARD.encode(lab_core::canonical_record_bytes(&explicit_empty).unwrap()),
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(info(&app).await, before);
    }
    for (path, selected) in [
        ("/v1/remote-worker/ready", &v2),
        ("/v2/remote-worker/ready", &v1),
    ] {
        let response = request(&app, "GET", path, selected, CAPABILITY, vec![], &[]).await;
        let status = response.status();
        let diagnostic = value(response).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{diagnostic}");
        assert_eq!(
            diagnostic["message"],
            "remote worker URI/identity version differs"
        );
        assert_eq!(info(&app).await, before);
    }
    // Even a valid V2 URI and the existing attempt capability cannot turn an
    // admitted Function transport into a Sandbox create/task/bootstrap join.
    let response = request(
        &app,
        "POST",
        "/v2/remote-worker/prepare",
        &v2,
        CAPABILITY,
        lab_core::canonical_record_bytes(&serde_json::to_value(&v2).unwrap()).unwrap(),
        &[],
    )
    .await;
    let status = response.status();
    let diagnostic = value(response).await;
    assert!(
        matches!(status, StatusCode::BAD_REQUEST | StatusCode::CONFLICT),
        "{diagnostic}"
    );
    assert_eq!(info(&app).await, before);
    let mut mixed = v2;
    mixed.call_id = "fc-fabricated".into();
    let response = request(
        &app,
        "GET",
        "/v2/remote-worker/ready",
        &mixed,
        CAPABILITY,
        vec![],
        &[],
    )
    .await;
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(info(&app).await, before);
}

#[tokio::test(flavor = "current_thread")]
async fn canceled_store_handlers_retain_slots_until_running_and_queued_work_really_finishes() {
    // These are actual Store transitions behind deterministic barriers. There
    // is no provider, compute grant, timeout-as-completion or sleep as proof.
    let t = tempfile::tempdir().unwrap();
    let store = Store::create(&t.path().join("lab.db"), "canceled-worker-admission").unwrap();
    let state = AppState {
        store: Arc::new(std::sync::Mutex::new(store)),
        token: Arc::new(vec![b'x'; 32]),
        science_slots: Arc::new(tokio::sync::Semaphore::new(2)),
        tiny: None,
        provider: None,
        handoff: None,
        activation: None,
        existing_host_inspector: None,
        exposure: None,
        remote_worker: Arc::new(RemoteWorkerIngress::unavailable()),
    };
    // Channel-backed barriers also unblock harmlessly if a failing assertion
    // drops its sender; a regression must not strand a blocking test thread.
    let (first_release, wait_first) = std::sync::mpsc::sync_channel(1);
    let (second_release, wait_second) = std::sync::mpsc::sync_channel(1);
    let (first_started, started) = tokio::sync::oneshot::channel();
    let first_admission = IngressAdmission(Arc::new(
        state.science_slots.clone().try_acquire_owned().unwrap(),
    ));
    let first_state = state.clone();
    let first = tokio::spawn(async move {
        worker_store(first_state, first_admission, move |store| {
            let _ = first_started.send(());
            if wait_first.recv().is_err() {
                return Ok(());
            }
            ordinary(
                store,
                "after-cancel-1",
                "session.create",
                json!({"session_id":"after-cancel-1"}),
                &[],
            );
            Ok(())
        })
        .await
    });
    started.await.unwrap(); // First blocking closure really owns the Store.
    first.abort();
    assert!(first.await.unwrap_err().is_cancelled());
    assert_eq!(state.science_slots.available_permits(), 1);

    let second_admission = IngressAdmission(Arc::new(
        state.science_slots.clone().try_acquire_owned().unwrap(),
    ));
    let (second_started, started) = tokio::sync::oneshot::channel();
    let (was_polled, polled) = tokio::sync::oneshot::channel();
    let second_state = state.clone();
    let second = tokio::spawn(async move {
        let mut work = Box::pin(worker_store(second_state, second_admission, move |store| {
            let _ = second_started.send(());
            if wait_second.recv().is_err() {
                return Ok(());
            }
            ordinary(
                store,
                "after-cancel-2",
                "session.create",
                json!({"session_id":"after-cancel-2"}),
                &[],
            );
            Ok(())
        }));
        // Poll the real wrapper until spawn_blocking has taken ownership. The
        // first closure still holds Store, so this cannot have completed.
        std::future::poll_fn(|cx| {
            assert!(work.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
        let _ = was_polled.send(());
        work.await
    });
    polled.await.unwrap();
    second.abort();
    assert!(second.await.unwrap_err().is_cancelled());
    assert_eq!(state.science_slots.available_permits(), 0);
    assert!(state.science_slots.clone().try_acquire_owned().is_err());

    first_release.send(()).unwrap();
    started.await.unwrap(); // Second entered only after first closure released Store/its slot.
    assert_eq!(state.science_slots.available_permits(), 1);
    second_release.send(()).unwrap();
    let recovered = tokio::time::timeout(
        std::time::Duration::from_secs(2),
        state.science_slots.clone().acquire_many_owned(2),
    )
    .await
    .unwrap()
    .unwrap();
    let facts = with_store_value(state, |store| {
        store.verify()?;
        Ok((
            store.entity("session:after-cancel-1")?.is_some(),
            store.entity("session:after-cancel-2")?.is_some(),
        ))
    })
    .await
    .unwrap();
    assert_eq!(facts, (true, true)); // Cancellation was not rollback.
    drop(recovered);
}

/// Uses a genuinely committed generated remote start only to test exact retained
/// receipt routing. No local adapter is configured or invoked by this request.
#[tokio::test]
async fn retained_start_survives_restart_without_local_adapter(){
    let temp=tempfile::tempdir().unwrap();
    let fixture=Fixture::new(temp.path());
    let command=fixture.consumed_command.clone();
    let expected=fixture.store.receipt(&command.command_id).unwrap().unwrap();
    let before=fixture.store.info().unwrap();
    drop(fixture);
    let store=Store::open(&temp.path().join("lab.db"),GENERATION).unwrap();
    let app=crate::router(store,OWNER.into()).unwrap();
    let send=|c:&Envelope|Request::builder().method("POST").uri("/v2/local-tiny/run")
        .header("Authorization",format!("Bearer {OWNER}")).header("Content-Type","application/json")
        .body(axum::body::Body::from(lab_core::canonical_record_bytes(&serde_json::to_value(c).unwrap()).unwrap())).unwrap();
    let response=app.clone().oneshot(send(&command)).await.unwrap();
    assert_eq!(response.status(),StatusCode::OK);
    assert_eq!(value(response).await,serde_json::to_value(expected).unwrap());
    let mut changed=command;changed.payload["worker_id"]=json!("another-worker");
    let response=app.clone().oneshot(send(&changed)).await.unwrap();
    assert_eq!(response.status(),StatusCode::CONFLICT);
    let observed=info(&app).await;
    assert_eq!(observed["head"],json!(before.head));
}
