//! Disposable FD/Store/duplex fault fixtures. Actual systemd/PrivateNetwork and
//! public TLS deployment require the director's separate retained qualification.
use super::*;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use http_body_util::BodyExt;
use std::{
    convert::Infallible,
    os::unix::fs::{symlink, PermissionsExt},
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tower::ServiceExt;

#[test]
fn activation_protocol_is_exact_and_never_accepts_another_pid_or_descriptor_set() {
    assert!(activation_values("42", "1", "worker-tls", 42).is_ok());
    for (pid, count, names) in [
        ("41", "1", "worker-tls"),
        ("042", "1", "worker-tls"),
        ("42", "01", "worker-tls"),
        ("42", "0", "worker-tls"),
        ("42", "2", "worker-tls:owner"),
        ("42", "1", "owner"),
        ("42", "1", "worker-tls:"),
        ("42", "1", ""),
    ] {
        assert!(activation_values(pid, count, names, 42).is_err());
    }
}

#[test]
fn named_tls_codec_uses_a_held_key_hash_and_never_accepts_legacy_private_path_fields() {
    let key="a".repeat(64);
    let value=serde_json::json!({"schema_version":2,"profile":"rust_worker_tls_named_inputs_v2",
        "listener":"127.0.0.1:19443","certificate_chain":[{"path":"/selected/public.der","sha256":"b".repeat(64)}],
        "private_key_sha256":key});
    let raw=lab_core::canonical_record_bytes(&value).unwrap();
    let (_,address)=named_config(&raw,&key).unwrap();
    assert_eq!(address,"127.0.0.1:19443".parse::<SocketAddr>().unwrap());
    assert!(named_config(&raw,&"c".repeat(64)).is_err());
    for (field,replacement) in [
        ("schema_version",serde_json::json!(1)),
        ("profile",serde_json::json!("rust_worker_tls_socket_v1")),
        ("listener",serde_json::json!("127.0.0.1:0")),
        ("private_key_sha256",serde_json::json!("A".repeat(64))),
        ("certificate_chain",serde_json::json!([])),
    ] {
        let mut changed=value.clone();changed[field]=replacement;
        assert!(named_config(&lab_core::canonical_record_bytes(&changed).unwrap(),&key).is_err());
    }
    let mut legacy=value.clone();legacy.as_object_mut().unwrap().remove("private_key_sha256");
    legacy["private_key"]=serde_json::json!({"path":"/must-not-open/private.der","sha256":key});
    assert!(named_config(&lab_core::canonical_record_bytes(&legacy).unwrap(),&key).is_err());
    assert!(named_config(&vec![b' ';MAX_CONFIG+1],&key).is_err());
}

#[test]
#[cfg_attr(
    not(target_os = "linux"),
    ignore = "Linux systemd/SO_ACCEPTCONN activation proof; must qualify on Linux"
)]
fn owned_fd_must_be_a_listening_tcp_socket_at_the_exact_bound_address() {
    let listener = StdListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let listener = adopt_listener(listener.into(), address).unwrap();
    assert_eq!(listener.local_addr().unwrap(), address);
    let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFD) };
    assert_ne!(flags & libc::FD_CLOEXEC, 0);
    let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFL) };
    assert_ne!(flags & libc::O_NONBLOCK, 0);
    let other = StdListener::bind("127.0.0.1:0").unwrap();
    assert!(adopt_listener(other.into(), address).is_err());
    let file = tempfile::tempfile().unwrap();
    assert!(adopt_listener(file.into(), address).is_err());
    let udp = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
    assert!(adopt_listener(udp.into(), address).is_err());
    let stream = std::net::TcpStream::connect_timeout(&address, Duration::from_secs(1)).unwrap();
    assert!(adopt_listener(stream.into(), address).is_err());
}

#[cfg(not(target_os = "linux"))]
#[test]
fn non_linux_activation_is_refused_before_config_key_or_fd_access() {
    let result = PreparedWorkerTls::prepare(Path::new("/not-read/non-linux/private-key-config"));
    assert!(
        matches!(result, Err(LabError::Invalid(message)) if message == "worker TLS socket activation requires Linux")
    );
}

fn generated_tls_material(root: &Path) -> (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) {
    // Disposable generated CA/key only. This helper never sees live credentials
    // and is executed solely by the director's explicit test qualification.
    std::fs::write(root.join("ca.cnf"), "[req]\nprompt=no\ndistinguished_name=dn\nx509_extensions=ext\n[dn]\nCN=generated-fixture-ca\n[ext]\nbasicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n").unwrap();
    std::fs::write(root.join("leaf.cnf"), "[req]\nprompt=no\ndistinguished_name=dn\n[dn]\nCN=fixture.invalid\n[ext]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:fixture.invalid\n").unwrap();
    let commands: &[&[&str]] = &[
        &[
            "req",
            "-x509",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "ca-key.pem",
            "-out",
            "ca.pem",
            "-days",
            "1",
            "-config",
            "ca.cnf",
        ],
        &[
            "req",
            "-new",
            "-newkey",
            "rsa:2048",
            "-nodes",
            "-keyout",
            "leaf-key.pem",
            "-out",
            "leaf.csr",
            "-config",
            "leaf.cnf",
        ],
        &[
            "x509",
            "-req",
            "-in",
            "leaf.csr",
            "-CA",
            "ca.pem",
            "-CAkey",
            "ca-key.pem",
            "-set_serial",
            "1",
            "-days",
            "1",
            "-extfile",
            "leaf.cnf",
            "-extensions",
            "ext",
            "-out",
            "leaf.pem",
        ],
        &["x509", "-in", "ca.pem", "-outform", "DER", "-out", "ca.der"],
        &[
            "x509", "-in", "leaf.pem", "-outform", "DER", "-out", "leaf.der",
        ],
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "leaf-key.pem",
            "-outform",
            "DER",
            "-out",
            "leaf-key.der",
        ],
        &[
            "pkcs8",
            "-topk8",
            "-nocrypt",
            "-in",
            "ca-key.pem",
            "-outform",
            "DER",
            "-out",
            "wrong-key.der",
        ],
    ];
    for argv in commands {
        let mut child = std::process::Command::new("/usr/bin/openssl")
            .args(*argv)
            .current_dir(root)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("LANG", "C")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("disposable TLS qualification requires /usr/bin/openssl");
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if std::time::Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("disposable TLS material generation exceeded deadline");
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert!(
            status.success(),
            "disposable TLS material generation failed"
        );
    }
    (
        std::fs::read(root.join("ca.der")).unwrap(),
        std::fs::read(root.join("leaf.der")).unwrap(),
        std::fs::read(root.join("leaf-key.der")).unwrap(),
        std::fs::read(root.join("wrong-key.der")).unwrap(),
    )
}

#[tokio::test]
async fn real_tls_over_duplex_checks_matching_key_explicit_ca_name_and_http1_alpn() {
    let t = tempfile::tempdir().unwrap();
    let (ca, leaf, key, wrong) = generated_tls_material(t.path());
    assert!(tls_config(vec![leaf.clone(), ca.clone()], wrong).is_err());
    let server = tls_config(vec![leaf, ca.clone()], key).unwrap();
    assert_eq!(server.alpn_protocols, vec![b"http/1.1".to_vec()]);
    assert_eq!(server.max_early_data_size, 0);
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca)).unwrap();
    let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    client.alpn_protocols = vec![b"http/1.1".to_vec()];
    let connector = tokio_rustls::TlsConnector::from(Arc::new(client));
    let acceptor = TlsAcceptor::from(server);
    let (server_io, client_io) = tokio::io::duplex(4096);
    let server_task = tokio::spawn({
        let acceptor = acceptor.clone();
        async move {
            let mut stream = acceptor.accept(server_io).await.unwrap();
            let mut bytes = [0; 4];
            stream.read_exact(&mut bytes).await.unwrap();
            assert_eq!(&bytes, b"ping");
            stream.write_all(b"pong").await.unwrap();
        }
    });
    let mut client = tokio::time::timeout(
        Duration::from_secs(3),
        connector.connect(
            rustls::pki_types::ServerName::try_from("fixture.invalid").unwrap(),
            client_io,
        ),
    )
    .await
    .unwrap()
    .unwrap();
    assert_eq!(client.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
    client.write_all(b"ping").await.unwrap();
    let mut bytes = [0; 4];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"pong");
    server_task.await.unwrap();
    let (server_io, client_io) = tokio::io::duplex(4096);
    let server_task = tokio::spawn(async move {
        let _ = acceptor.accept(server_io).await;
    });
    assert!(tokio::time::timeout(
        Duration::from_secs(3),
        connector.connect(
            rustls::pki_types::ServerName::try_from("wrong.invalid").unwrap(),
            client_io
        )
    )
    .await
    .unwrap()
    .is_err());
    tokio::time::timeout(Duration::from_secs(3), server_task)
        .await
        .unwrap()
        .unwrap();
}

#[test]
fn private_files_are_bounded_exact_and_never_follow_symlinks_or_accept_open_keys() {
    let t = tempfile::tempdir().unwrap();
    let base = t.path().canonicalize().unwrap();
    let path = base.join("private.der");
    std::fs::write(&path, b"generated invalid DER fixture").unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let raw = private_read(&path, 128, true).unwrap();
    assert_eq!(raw, b"generated invalid DER fixture");
    assert!(private_read(&path, 2, true).is_err());
    let link = base.join("link.der");
    symlink(&path, &link).unwrap();
    assert!(private_read(&link, 128, true).is_err());
    let directory_link = base.join("directory-link");
    symlink(&base, &directory_link).unwrap();
    assert!(private_read(&directory_link.join("private.der"), 128, true).is_err());
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    assert!(private_read(&path, 128, true).is_err());
    assert!(private_read(&path, 128, false).is_ok());
    assert!(selected_file(
        &FileRef {
            path: path.to_string_lossy().into(),
            sha256: "a".repeat(64)
        },
        false
    )
    .is_err());
    assert!(tls_config(vec![raw], b"not a PKCS8 key".to_vec()).is_err());
}

#[tokio::test(start_paused = true)]
async fn stalled_reads_and_writes_timeout_without_sockets() {
    let (stream, _peer) = tokio::io::duplex(1);
    let mut io = DeadlineIo::new(
        stream,
        Duration::from_secs(2),
        Instant::now() + Duration::from_secs(20),
    );
    let mut one = [0u8];
    let begin = Instant::now();
    assert_eq!(
        io.read_exact(&mut one).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(Instant::now() - begin, Duration::from_secs(2));
    let (stream, _peer) = tokio::io::duplex(1);
    let mut io = DeadlineIo::new(
        stream,
        Duration::from_secs(2),
        Instant::now() + Duration::from_secs(20),
    );
    assert_eq!(
        io.write_all(b"ab").await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
}

#[tokio::test(start_paused = true)]
async fn useful_progress_cannot_extend_total_lifetime_and_unused_direction_does_not_expire() {
    let (stream, mut peer) = tokio::io::duplex(1);
    let mut io = DeadlineIo::new(
        stream,
        Duration::from_secs(2),
        Instant::now() + Duration::from_secs(20),
    );
    tokio::time::sleep(Duration::from_secs(12)).await;
    io.write_all(b"a").await.unwrap(); // No prior blocked write; no stale idle timer.
    let mut one = [0u8];
    peer.read_exact(&mut one).await.unwrap();
    assert_eq!(one, [b'a']);
    let (stream, mut peer) = tokio::io::duplex(1);
    let mut io = DeadlineIo::new(
        stream,
        Duration::from_secs(2),
        Instant::now() + Duration::from_secs(3),
    );
    let producer = tokio::spawn(async move {
        for _ in 0..10 {
            tokio::time::sleep(Duration::from_secs(1)).await;
            if peer.write_all(b"x").await.is_err() {
                break;
            }
        }
    });
    let mut ten = [0u8; 10];
    assert_eq!(
        io.read_exact(&mut ten).await.unwrap_err().kind(),
        io::ErrorKind::TimedOut
    );
    producer.abort();
}

struct PendingBody;
impl HttpBody for PendingBody {
    type Data = axum::body::Bytes;
    type Error = Infallible;
    fn poll_frame(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Pending
    }
}
#[tokio::test(start_paused = true)]
async fn body_has_a_fixed_deadline_and_emits_one_bounded_error() {
    let mut body = DeadlineBody::new(PendingBody, Duration::from_secs(3));
    let begin = Instant::now();
    let error = body.frame().await.unwrap().unwrap_err();
    assert_eq!(
        error.downcast_ref::<io::Error>().unwrap().kind(),
        io::ErrorKind::TimedOut
    );
    assert_eq!(Instant::now() - begin, Duration::from_secs(3));
    assert!(body.is_end_stream());
    assert!(body.frame().await.is_none());
    let raw = Body::from("complete generated bytes");
    let body = DeadlineBody::new(raw, Duration::from_secs(3));
    assert_eq!(
        body.collect().await.unwrap().to_bytes().as_ref(),
        b"complete generated bytes"
    );
}

#[tokio::test]
async fn public_router_has_no_owner_routes_and_retains_the_same_single_store() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("lab.db");
    let store = Store::create(&path, "worker-tls-fixture").unwrap();
    let token = "generated-owner-token-that-is-at-least-thirty-two-characters";
    let pair = crate::router_pair_with_remote_worker_adapter(
        store,
        token.into(),
        None,
        None,
        None,
        None,
        None,
        RemoteWorkerIngress::unavailable(),
    )
    .unwrap();
    let response = pair
        .owner
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v2/info")
                .header("Authorization", format!("Bearer {token}"))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    drop(response);
    for (method, uri) in [
        ("GET", "/v2/info"),
        ("POST", "/v2/commands"),
        ("GET", "/v2/artifacts/private"),
        ("POST", "/v2/provider/run"),
    ] {
        let response = pair
            .worker
            .0
            .clone()
            .oneshot(
                Request::builder()
                    .method(method)
                    .uri(uri)
                    .header("Authorization", format!("Bearer {token}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }
    drop(pair.owner);
    assert!(Store::open(&path, "worker-tls-fixture").is_err()); // Worker retains shared writer.
    drop(pair.worker);
    Store::open(&path, "worker-tls-fixture")
        .unwrap()
        .verify()
        .unwrap();
}

// This fixture constructs PreparedWorkerTls manually from disposable loopback
// TCP and generated certificates. It exercises the real serve/Hyper path; it
// does not qualify systemd FD3, a public endpoint or a production worker origin.
struct ManualLoopbackTls {
    address: std::net::SocketAddr,
    connector: tokio_rustls::TlsConnector,
    shutdown: watch::Sender<bool>,
    task: Option<tokio::task::JoinHandle<Result<(), LabError>>>,
}
impl ManualLoopbackTls {
    fn start(worker: WorkerOnlyRouter, ca: Vec<u8>, leaf: Vec<u8>, key: Vec<u8>) -> Self {
        let listener = StdListener::bind("127.0.0.1:0").unwrap();
        Self::start_on(listener,worker,ca,leaf,key,|_,_|{})
    }
    fn start_on(listener:StdListener,mut worker:WorkerOnlyRouter,ca:Vec<u8>,leaf:Vec<u8>,key:Vec<u8>,
        select:impl FnOnce(&mut PreparedWorkerTls,&mut WorkerOnlyRouter))->Self {
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let mut prepared = PreparedWorkerTls {
            #[cfg(target_os="linux")]
            olmo_lease:None,
            certificate_chain:vec![leaf.clone(),ca.clone()],
            listener,
            tls: tls_config(vec![leaf.clone(), ca.clone()], key.clone()).unwrap(),
            certificate: leaf,
            key_sha256: sagrada_lab::sha256(&key),
            config_sha256: sagrada_lab::sha256(b"explicit disposable manual TLS serve fixture"),
            named_custody: None,
        };
        select(&mut prepared,&mut worker);
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca)).unwrap();
        let mut client = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        client.alpn_protocols = vec![b"http/1.1".to_vec()];
        let (shutdown, receiver) = watch::channel(false);
        let task = tokio::spawn(prepared.serve(worker, receiver));
        Self {
            address,
            connector: tokio_rustls::TlsConnector::from(Arc::new(client)),
            shutdown,
            task: Some(task),
        }
    }

    async fn exchange(&self, request: &[u8]) -> Vec<u8> {
        self.exchange_at(self.address,request).await
    }
    async fn exchange_at(&self, address:SocketAddr, request:&[u8])->Vec<u8>{
        let tcp = tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(address),
        )
        .await
        .expect("manual loopback connection timed out")
        .unwrap();
        let mut tls = tokio::time::timeout(
            Duration::from_secs(3),
            self.connector.connect(
                rustls::pki_types::ServerName::try_from("fixture.invalid").unwrap(),
                tcp,
            ),
        )
        .await
        .expect("manual loopback handshake timed out")
        .unwrap();
        assert_eq!(tls.get_ref().1.alpn_protocol(), Some(&b"http/1.1"[..]));
        tokio::time::timeout(Duration::from_secs(3), tls.write_all(request))
            .await
            .expect("manual loopback request write timed out")
            .unwrap();
        let mut raw = Vec::new();
        // Read until real connection shutdown, with independent time/size bounds.
        // A bounded prefix alone cannot establish complete HTTP delivery.
        tokio::time::timeout(
            Duration::from_secs(5),
            tls.take(128 * 1024 + 1).read_to_end(&mut raw),
        )
        .await
        .expect("manual loopback response did not close")
        .unwrap();
        assert!(raw.len() <= 128 * 1024, "manual loopback response bound");
        raw
    }

    async fn finish(mut self) {
        self.shutdown.send(true).unwrap();
        let mut task = self.task.take().unwrap();
        match tokio::time::timeout(Duration::from_secs(7), &mut task).await {
            Ok(result) => result.unwrap().unwrap(),
            Err(_) => {
                task.abort();
                let _ = task.await;
                panic!("worker TLS shutdown exceeded fixed drain bound");
            }
        }
        // The joined server has dropped its sole listener, not merely stopped
        // accepting requests while leaving an orphan task/socket behind.
        assert!(tokio::time::timeout(
            Duration::from_secs(1),
            tokio::net::TcpStream::connect(self.address),
        )
        .await
        .unwrap()
        .is_err());
    }
}
impl Drop for ManualLoopbackTls {
    fn drop(&mut self) {
        // A failed assertion cannot leave the test server running. Successful
        // tests must use finish(), which proves orderly bounded shutdown.
        if let Some(task) = &self.task {
            task.abort();
        }
    }
}

fn http_response(raw: &[u8], expected_status: u16) -> &[u8] {
    let boundary = raw
        .windows(4)
        .position(|part| part == b"\r\n\r\n")
        .expect("complete HTTP response headers");
    let headers = std::str::from_utf8(&raw[..boundary]).unwrap();
    let mut lines = headers.split("\r\n");
    let status = lines.next().unwrap();
    assert!(status.starts_with(&format!("HTTP/1.1 {expected_status} ")));
    let headers: Vec<_> = lines
        .map(|line| {
            line.split_once(':')
                .expect("HTTP response header separator")
        })
        .collect();
    let lengths: Vec<_> = headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
        .map(|(_, value)| value.trim().parse::<usize>().unwrap())
        .collect();
    assert_eq!(lengths.len(), 1, "exact HTTP response length required");
    assert!(!headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("transfer-encoding")));
    assert!(headers.iter().any(|(name, value)| {
        name.eq_ignore_ascii_case("connection") && value.trim().eq_ignore_ascii_case("close")
    }));
    let body = &raw[boundary + 4..];
    assert_eq!(
        body.len(),
        lengths[0],
        "complete response, no second pipeline response"
    );
    body
}

#[tokio::test]
async fn actual_tls_http_server_delivers_full_body_excludes_owner_and_dispatches_one_pipeline_request(
) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let t = tempfile::tempdir().unwrap();
    let (ca, leaf, key, _) = generated_tls_material(t.path());
    let path = t.path().join("actual-http.db");
    let store = Store::create(&path, "actual-worker-tls-fixture").unwrap();
    let head = store.info().unwrap().head;
    let token = "generated-owner-token-that-is-at-least-thirty-two-characters";
    let pair = crate::router_pair_with_remote_worker_adapter(
        store,
        token.into(),
        None,
        None,
        None,
        None,
        None,
        RemoteWorkerIngress::unavailable(),
    )
    .unwrap();
    let expected: Vec<u8> = (0..65536).map(|i| (i % 251) as u8).collect();
    let payload = expected.clone();
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    // Only this test adds a generated byte route. It provides no authority,
    // Store mutation or production constructor; real worker routes are retained.
    let worker = WorkerOnlyRouter(
        pair.worker
            .0
            .route(
                "/fixture/full-output",
                axum::routing::get(move || {
                    let payload = payload.clone();
                    async move { payload }
                }),
            )
            .layer(axum::middleware::from_fn(
                move |request: Request<Body>, next: axum::middleware::Next| {
                    let observed = observed.clone();
                    async move {
                        observed.fetch_add(1, Ordering::SeqCst);
                        next.run(request).await
                    }
                },
            )),
        None,
    );
    let server = ManualLoopbackTls::start(worker, ca, leaf, key);
    for (method, uri) in [
        ("GET", "/v2/info"),
        ("POST", "/v2/commands"),
        ("GET", "/v2/artifacts/private"),
        ("POST", "/v2/provider/run"),
    ] {
        let raw = server
            .exchange(
                format!("{method} {uri} HTTP/1.1\r\nHost: fixture.invalid\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n")
                    .as_bytes(),
            )
            .await;
        assert!(http_response(&raw, 404).is_empty());
    }
    assert_eq!(requests.load(Ordering::SeqCst), 4);
    let pipeline = format!(
        "GET /fixture/full-output HTTP/1.1\r\nHost: fixture.invalid\r\n\r\nPOST /v2/commands HTTP/1.1\r\nHost: fixture.invalid\r\nAuthorization: Bearer {token}\r\nContent-Length: 0\r\n\r\n"
    );
    let raw = server.exchange(pipeline.as_bytes()).await;
    assert_eq!(http_response(&raw, 200), expected.as_slice());
    assert_eq!(requests.load(Ordering::SeqCst), 5);
    server.finish().await;
    assert!(Store::open(&path, "actual-worker-tls-fixture").is_err());
    drop(pair.owner);
    let reopened = Store::open(&path, "actual-worker-tls-fixture").unwrap();
    assert_eq!(reopened.info().unwrap().head, head);
    reopened.verify().unwrap();
}

#[tokio::test]
async fn actual_tls_http_server_rejects_malformed_and_oversize_headers_before_router_effects() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let t = tempfile::tempdir().unwrap();
    let (ca, leaf, key, _) = generated_tls_material(t.path());
    let path = t.path().join("invalid-http.db");
    let store = Store::create(&path, "invalid-worker-tls-fixture").unwrap();
    let head = store.info().unwrap().head;
    let pair = crate::router_pair_with_remote_worker_adapter(
        store,
        "generated-owner-token-that-is-at-least-thirty-two-characters".into(),
        None,
        None,
        None,
        None,
        None,
        RemoteWorkerIngress::unavailable(),
    )
    .unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let observed = requests.clone();
    let worker = WorkerOnlyRouter(pair.worker.0.layer(axum::middleware::from_fn(
        move |request: Request<Body>, next: axum::middleware::Next| {
            let observed = observed.clone();
            async move {
                observed.fetch_add(1, Ordering::SeqCst);
                next.run(request).await
            }
        },
    )),None);
    let server = ManualLoopbackTls::start(worker, ca, leaf, key);
    let malformed = b"GET /v2/info HTTP/1.1\r\nHost: fixture.invalid\r\nInvalid Header: x\r\n\r\n";
    assert!(http_response(&server.exchange(malformed).await, 400).is_empty());
    let mut many = String::from("GET /v2/info HTTP/1.1\r\nHost: fixture.invalid\r\n");
    for i in 0..40 {
        many.push_str(&format!("X-Generated-{i}: x\r\n"));
    }
    many.push_str("\r\n");
    assert!(http_response(&server.exchange(many.as_bytes()).await, 431).is_empty());
    let large = format!(
        "GET /v2/info HTTP/1.1\r\nHost: fixture.invalid\r\nX-Generated-Oversize: {}\r\n\r\n",
        "x".repeat(20 * 1024)
    );
    assert!(http_response(&server.exchange(large.as_bytes()).await, 431).is_empty());
    assert_eq!(requests.load(Ordering::SeqCst), 0);
    server.finish().await;
    drop(pair.owner);
    let reopened = Store::open(&path, "invalid-worker-tls-fixture").unwrap();
    assert_eq!(reopened.info().unwrap().head, head);
    reopened.verify().unwrap();
}

#[cfg(all(target_os="linux",feature="olmo-probe-rehearsal"))]
#[tokio::test]
async fn translated_ingress_checks_actual_tls_peer_and_public_address() {
    use lab_store::sandbox::olmo_listener::ServingLease;
    let directory=tempfile::tempdir().unwrap();
    let (ca, leaf, key, _)=generated_tls_material(directory.path());
    let backend=StdListener::bind("127.0.0.3:0").unwrap();
    let bind=backend.local_addr().unwrap();
    let frontend=tokio::net::TcpListener::bind(("127.0.0.2",bind.port())).await.unwrap();
    let advertised=frontend.local_addr().unwrap();
    let authority=format!("fixture.invalid:{}",bind.port());
    let (lease,marker)=ServingLease::generated_loopback(authority.clone());
    let server=ManualLoopbackTls::start_on(backend,WorkerOnlyRouter(Router::new(),None),ca,leaf,key,
        |tls,router|{tls.olmo_lease=Some(lease);router.1=Some(marker);});
    let relay=tokio::spawn(async move {
        for _ in 0..4 {
            let (mut outside,_)=frontend.accept().await.unwrap();
            let mut inside=tokio::net::TcpStream::connect(bind).await.unwrap();
            tokio::io::copy_bidirectional(&mut outside,&mut inside).await.unwrap();
        }
    });
    let request=|host:&str,extra:&str|format!("GET /language/v1/ingress-check HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n");
    let wrong=server.exchange_at(advertised,request("other.invalid:443","").as_bytes()).await;
    assert!(wrong.starts_with(b"HTTP/1.1 403"));
    let forged=server.exchange_at(advertised,request(&authority,"X-Forwarded-For: 71.2.3.4\r\n").as_bytes()).await;
    assert!(forged.starts_with(b"HTTP/1.1 400"));
    let mut hashes=Vec::new();
    for _ in 0..2 {
        let response=server.exchange_at(advertised,request(&authority,"").as_bytes()).await;
        assert!(response.starts_with(b"HTTP/1.1 200"));
        let body=response.windows(4).position(|s|s==b"\r\n\r\n").unwrap()+4;
        let headers=std::str::from_utf8(&response[..body]).unwrap().to_ascii_lowercase();
        assert!(headers.contains("content-type: application/octet-stream\r\n"));
        assert!(headers.contains("content-length: 32\r\n"));
        assert_eq!(response[body..].len(),32);
        hashes.push(sagrada_lab::sha256(&response[body..]));
    }
    assert_ne!(hashes[0],hashes[1]);
    relay.await.unwrap();
    server.finish().await;
}
