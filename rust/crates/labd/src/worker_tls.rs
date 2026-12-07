//! Named inherited worker-only TLS listener. No TCP bind fallback, proxy trust,
//! owner routes, TLS credentials in requests, or secondary Store is supported.
use crate::remote_worker::RemoteWorkerIngress;
use axum::Router;
use http_body::{Body as HttpBody, Frame, SizeHint};
use hyper::service::Service as _;
use hyper::{body::Incoming, server::conn::http1, service::service_fn};
use hyper_util::{
    rt::{TokioIo, TokioTimer},
    service::TowerToHyperService,
};
use lab_core::LabError;
use lab_store::worker_gate::FixedWorkerVerifier;
use lab_store::systemd_inputs::NamedTlsCustody;
#[cfg(test)]
use lab_store::Store;
use serde::Deserialize;
use std::{
    ffi::CString,
    fs::{File, Metadata},
    future::Future,
    io::{self, Read},
    net::{SocketAddr, TcpListener as StdListener},
    os::{
        fd::{AsFd, AsRawFd, FromRawFd, OwnedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Component, Path},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::TcpListener,
    sync::{watch, Semaphore},
    task::JoinSet,
    time::{Instant, Sleep},
};
use tokio_rustls::{
    rustls::{
        self,
        pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer},
    },
    TlsAcceptor,
};

const MAX_CONFIG: usize = 16 * 1024;
const MAX_DER: usize = 64 * 1024;
const MAX_CONNECTIONS: usize = 8;
const MAX_HANDSHAKES: usize = 4;
const HANDSHAKE: Duration = Duration::from_secs(5);
const HEADER: Duration = Duration::from_secs(5);
const BODY: Duration = Duration::from_secs(30);
const IDLE: Duration = Duration::from_secs(10);
const LIFETIME: Duration = Duration::from_secs(45);
const DRAIN: Duration = Duration::from_secs(5);
type BoxError = Box<dyn std::error::Error + Send + Sync>;

fn invalid(s: &str) -> LabError {
    LabError::Invalid(s.into())
}
fn storage() -> LabError {
    LabError::Storage("worker TLS unavailable".into())
}
fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "worker I/O deadline")
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FileRef {
    path: String,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema_version: u32,
    profile: String,
    listener: String,
    certificate_chain: Vec<FileRef>,
    private_key: FileRef,
}

/// An explicit new codec: the private key is an already held named input, not
/// a pathname that a restricted service could reopen or a caller could select.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NamedConfig {
    schema_version: u32,
    profile: String,
    listener: String,
    certificate_chain: Vec<FileRef>,
    private_key_sha256: String,
}
fn named_config(raw: &[u8], key_sha256: &str) -> Result<(NamedConfig, SocketAddr), LabError> {
    if raw.is_empty() || raw.len() > MAX_CONFIG {
        return Err(invalid("named worker TLS config bound"));
    }
    let config: NamedConfig = serde_json::from_value(lab_core::decode_record_json(raw)?)
        .map_err(|_| invalid("named worker TLS config fields"))?;
    if config.schema_version != 2
        || config.profile != "rust_worker_tls_named_inputs_v2"
        || config.certificate_chain.is_empty()
        || config.certificate_chain.len() > 4
    {
        return Err(invalid("named worker TLS config profile"));
    }
    lab_core::validate_digest(&config.private_key_sha256)?;
    if config.private_key_sha256 != key_sha256 {
        return Err(invalid("named worker TLS selected key differs"));
    }
    let address: SocketAddr = config.listener.parse()
        .map_err(|_| invalid("named worker TLS listen address"))?;
    if config.listener != address.to_string() || address.port() == 0 {
        return Err(invalid("named worker TLS listen address"));
    }
    Ok((config, address))
}

fn stable(a: &Metadata, b: &Metadata) -> bool {
    (
        a.dev(),
        a.ino(),
        a.uid(),
        a.gid(),
        a.mode(),
        a.nlink(),
        a.len(),
        a.mtime(),
        a.mtime_nsec(),
        a.ctime(),
        a.ctime_nsec(),
    ) == (
        b.dev(),
        b.ino(),
        b.uid(),
        b.gid(),
        b.mode(),
        b.nlink(),
        b.len(),
        b.mtime(),
        b.mtime_nsec(),
        b.ctime(),
        b.ctime_nsec(),
    )
}
fn owned(m: &Metadata) -> bool {
    m.uid() == 0 || m.uid() == unsafe { libc::geteuid() }
}

// Each openat owns exactly one returned FD. Directory descriptors, rather than
// re-resolved parent paths, anchor the walk; no symlink or write is accepted.
// Linux O_PATH anchors permit search-only ancestors such as root:service 0710.
// The final leaf still requires an actual read; non-Linux behavior is unchanged.
pub(crate) fn private_read(
    path: &Path,
    maximum: usize,
    private: bool,
) -> Result<Vec<u8>, LabError> {
    read_selected_file(path, maximum, private, false)
}

/// Read a per-invocation manager selection. Every directory and the final
/// file must remain under root's exclusive write control.
#[cfg(target_os = "linux")]
pub(crate) fn manager_read(path: &Path, maximum: usize) -> Result<Vec<u8>, LabError> {
    read_selected_file(path, maximum, false, true)
}

fn read_selected_file(path: &Path, maximum: usize, private: bool, root_only: bool) -> Result<Vec<u8>, LabError> {
    if !path.is_absolute() {
        return Err(invalid("worker TLS path must be absolute"));
    }
    let mut parts = path.components();
    if !matches!(parts.next(), Some(Component::RootDir)) {
        return Err(invalid("worker TLS path"));
    }
    #[cfg(target_os = "linux")]
    let directory_access = libc::O_PATH;
    #[cfg(not(target_os = "linux"))]
    let directory_access = libc::O_RDONLY;
    let root = CString::new("/").unwrap();
    let fd = unsafe {
        libc::open(
            root.as_ptr(),
            directory_access | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(storage());
    }
    let mut dir = unsafe { File::from_raw_fd(fd) };
    let names: Vec<_> = parts.collect();
    if names.is_empty() {
        return Err(invalid("worker TLS file missing"));
    }
    for (index, part) in names.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err(invalid("worker TLS path components"));
        };
        let name = CString::new(name.as_bytes()).map_err(|_| invalid("worker TLS path"))?;
        let last = index + 1 == names.len();
        let flags = (if last { libc::O_RDONLY } else { directory_access })
            | libc::O_CLOEXEC
            | libc::O_NOFOLLOW
            | libc::O_NONBLOCK
            | if last { 0 } else { libc::O_DIRECTORY };
        let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
        if fd < 0 {
            return Err(storage());
        }
        let mut file = unsafe { File::from_raw_fd(fd) };
        let before = file.metadata().map_err(|_| storage())?;
        if !owned(&before) || root_only && (before.uid() != 0 || before.mode() & 0o022 != 0) {
            return Err(invalid("worker TLS file owner"));
        }
        if !last {
            let trusted_sticky = before.uid() == 0 && before.mode() & 0o1000 != 0;
            if !before.is_dir() || before.mode() & 0o022 != 0 && !trusted_sticky {
                return Err(invalid("worker TLS parent permissions"));
            }
            dir = file;
            continue;
        }
        let mode = before.mode() & 0o777;
        if !before.is_file()
            || before.nlink() != 1
            || before.len() == 0
            || before.len() > maximum as u64
            || before.mode() & 0o022 != 0
            || private && !matches!(mode, 0o400 | 0o600)
        {
            return Err(invalid("worker TLS file permissions or bound"));
        }
        let mut raw = Vec::new();
        (&mut file)
            .take(maximum as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| storage())?;
        if raw.len() as u64 != before.len()
            || !stable(&before, &file.metadata().map_err(|_| storage())?)
        {
            return Err(invalid("worker TLS file changed"));
        }
        return Ok(raw);
    }
    Err(invalid("worker TLS file missing"))
}
fn selected_file(r: &FileRef, private: bool) -> Result<Vec<u8>, LabError> {
    lab_core::validate_digest(&r.sha256)?;
    let raw = private_read(Path::new(&r.path), MAX_DER, private)?;
    if sagrada_lab::sha256(&raw) != r.sha256 {
        return Err(invalid("worker TLS file hash differs"));
    }
    Ok(raw)
}

fn activation_values(pid: &str, count: &str, names: &str, actual_pid: u32) -> Result<(), LabError> {
    if pid != actual_pid.to_string() || count != "1" || names != "worker-tls" {
        return Err(invalid("worker TLS activation PID/count/name differs"));
    }
    Ok(())
}
fn socket_int(fd: i32, option: i32) -> Result<i32, LabError> {
    socket_int_at(fd, libc::SOL_SOCKET, option)
}
fn socket_int_at(fd: i32, level: i32, option: i32) -> Result<i32, LabError> {
    let mut value: libc::c_int = 0;
    let mut length = std::mem::size_of_val(&value) as libc::socklen_t;
    let status = unsafe {
        libc::getsockopt(
            fd,
            level,
            option,
            (&mut value as *mut libc::c_int).cast(),
            &mut length,
        )
    };
    if status != 0 || length as usize != std::mem::size_of_val(&value) {
        return Err(invalid("worker TLS inherited socket type"));
    }
    Ok(value)
}
fn adopt_listener(fd: OwnedFd, expected: SocketAddr) -> Result<StdListener, LabError> {
    let file = File::from(fd);
    if file.metadata().map_err(|_| storage())?.mode() & libc::S_IFMT as u32 != libc::S_IFSOCK as u32
        || socket_int(file.as_raw_fd(), libc::SO_TYPE)? != libc::SOCK_STREAM
        || socket_int(file.as_raw_fd(), libc::SO_ACCEPTCONN)? != 1
    {
        return Err(invalid("worker TLS FD is not a listening TCP socket"));
    }
    let listener = StdListener::from(OwnedFd::from(file));
    if listener.local_addr().map_err(|_| storage())? != expected {
        return Err(invalid("worker TLS inherited socket address differs"));
    }
    if expected.is_ipv6()
        && socket_int_at(listener.as_raw_fd(), libc::IPPROTO_IPV6, libc::IPV6_V6ONLY)? != 1
    {
        return Err(invalid("worker TLS IPv6 listener must be IPv6-only"));
    }
    listener.set_nonblocking(true).map_err(|_| storage())?;
    let flags = unsafe { libc::fcntl(listener.as_raw_fd(), libc::F_GETFD) };
    if flags < 0
        || unsafe {
            libc::fcntl(
                listener.as_raw_fd(),
                libc::F_SETFD,
                flags | libc::FD_CLOEXEC,
            )
        } < 0
    {
        return Err(storage());
    }
    Ok(listener)
}

/// Must run before the Tokio runtime or any other application threads exist.
/// A validated systemd activation transfers ownership of this process's FD3
/// exactly once. A refusal has no TCP bind fallback.
fn inherited_listener(expected: SocketAddr) -> Result<StdListener, LabError> {
    let pid = std::env::var("LISTEN_PID").map_err(|_| invalid("worker TLS activation missing"))?;
    let count =
        std::env::var("LISTEN_FDS").map_err(|_| invalid("worker TLS activation missing"))?;
    let names =
        std::env::var("LISTEN_FDNAMES").map_err(|_| invalid("worker TLS activation missing"))?;
    activation_values(&pid, &count, &names, std::process::id())?;
    for name in ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"] {
        std::env::remove_var(name);
    }
    if unsafe { libc::fcntl(3, libc::F_GETFD) } < 0 {
        return Err(invalid("worker TLS inherited FD missing"));
    }
    let fd = unsafe { OwnedFd::from_raw_fd(3) };
    adopt_listener(fd, expected)
}
pub fn refuse_unused_activation() -> Result<(), LabError> {
    if ["LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"]
        .iter()
        .any(|k| std::env::var_os(k).is_some())
    {
        return Err(invalid(
            "worker TLS activation supplied without configuration",
        ));
    }
    Ok(())
}

/// Retains the actual matching rustls configuration and sole inherited socket.
/// Private fields prevent substitution between qualification and serving.
pub struct PreparedWorkerTls {
    #[cfg(target_os="linux")]
    olmo_lease:Option<lab_store::sandbox::olmo_listener::ServingLease>,
    certificate_chain:Vec<Vec<u8>>,
    listener: StdListener,
    tls: Arc<rustls::ServerConfig>,
    certificate: Vec<u8>,
    key_sha256: String,
    config_sha256: String,
    named_custody: Option<Arc<NamedTlsCustody>>,
}
fn tls_config(
    certificates: Vec<Vec<u8>>,
    key: Vec<u8>,
) -> Result<Arc<rustls::ServerConfig>, LabError> {
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
    .map_err(|_| invalid("worker TLS protocol configuration"))?
    .with_no_client_auth()
    .with_single_cert(
        certificates.into_iter().map(CertificateDer::from).collect(),
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key)),
    )
    .map_err(|_| invalid("worker TLS certificate/key mismatch"))?;
    tls.alpn_protocols = vec![b"http/1.1".to_vec()];
    tls.max_early_data_size = 0;
    Ok(Arc::new(tls))
}
impl PreparedWorkerTls {
    #[cfg(feature="olmo-probe-rehearsal")]
    pub(crate) fn generated_olmo_report_fixture(listener:StdListener,certificates:Vec<Vec<u8>>,key:Vec<u8>)->Result<Self,LabError>{
        if !listener.local_addr().map_err(|_|storage())?.ip().is_loopback() || certificates.len()!=2{return Err(invalid("Generated TLS must be loopback only"));}
        let certificate=certificates[0].clone();let key_sha256=sagrada_lab::sha256(&key);
        let tls=tls_config(certificates.clone(),key)?;
        Ok(Self{listener,tls,certificate,key_sha256,certificate_chain:certificates,config_sha256:sagrada_lab::sha256(b"generated report fixture"),named_custody:None,
            #[cfg(target_os="linux")] olmo_lease:None})
    }

    pub fn prepare(path: &Path) -> Result<Self, LabError> {
        // This release qualifies systemd activation/PrivateNetwork on Linux.
        // Do not substitute another platform's weaker/different socket proof.
        if !cfg!(target_os = "linux") {
            return Err(invalid("worker TLS socket activation requires Linux"));
        }
        let raw = private_read(path, MAX_CONFIG, true)?;
        let config: Config = serde_json::from_value(lab_core::decode_record_json(&raw)?)
            .map_err(|_| invalid("worker TLS config fields"))?;
        if config.schema_version != 1
            || config.profile != "rust_worker_tls_socket_v1"
            || config.certificate_chain.is_empty()
            || config.certificate_chain.len() > 4
        {
            return Err(invalid("worker TLS config profile"));
        }
        let address: SocketAddr = config
            .listener
            .parse()
            .map_err(|_| invalid("worker TLS listen address"))?;
        if config.listener != address.to_string() || address.port() == 0 {
            return Err(invalid("worker TLS listen address"));
        }
        let mut certificates = Vec::new();
        for item in &config.certificate_chain {
            certificates.push(selected_file(item, false)?);
        }
        let certificate = certificates[0].clone();
        let key = selected_file(&config.private_key, true)?;
        let tls = tls_config(certificates.clone(), key)?;
        let listener = inherited_listener(address)?;
        Ok(Self {
            #[cfg(target_os="linux")]
            olmo_lease:None,
            certificate_chain:certificates,
            listener,
            tls,
            certificate,
            key_sha256: config.private_key.sha256,
            config_sha256: sagrada_lab::sha256(&raw),
            named_custody: None,
        })
    }
    /// Receives the sole already-captured socket and the same sealed private
    /// inputs retained by the V2 runtime. No environment capture, private path
    /// read, new listener bind or serializable custody proof occurs here.
    pub fn prepare_named(
        listener: StdListener,
        custody: Arc<NamedTlsCustody>,
    ) -> Result<Self, LabError> {
        if !cfg!(target_os = "linux") {
            return Err(invalid("named worker TLS requires Linux"));
        }
        custody.check_held()?;
        let (config, address) = named_config(custody.config_bytes()?, custody.key_sha256())?;
        let mut certificates = Vec::new();
        for item in &config.certificate_chain {
            certificates.push(selected_file(item, false)?);
        }
        let certificate = certificates[0].clone();
        let tls = tls_config(certificates.clone(), custody.key_bytes()?.to_vec())?;
        let listener = adopt_listener(listener.into(), address)?;
        custody.check_held()?;
        Ok(Self {
            #[cfg(target_os="linux")]
            olmo_lease:None,
            certificate_chain:certificates,
            listener,
            tls,
            certificate,
            key_sha256: custody.key_sha256().into(),
            config_sha256: custody.config_sha256().into(),
            named_custody: Some(custody),
        })
    }
    #[cfg(target_os="linux")]
    pub fn qualify_olmo(&mut self,store:&mut lab_store::Store)->Result<(),LabError>{
        self.qualify_olmo_route(store, None)
    }
    #[cfg(target_os="linux")]
    pub fn qualify_olmo_route(&mut self,store:&mut lab_store::Store,
        translation:Option<lab_store::sandbox::olmo_listener::LightsailTranslation>)->Result<(),LabError>{
        self.qualify_olmo_route_for_host(store, translation, None)
    }
    #[cfg(target_os="linux")]
    pub(crate) fn qualify_olmo_route_for_host(
        &mut self,
        store: &mut lab_store::Store,
        translation: Option<lab_store::sandbox::olmo_listener::LightsailTranslation>,
        enrolled_host: Option<&lab_store::sandbox::olmo_listener::EnrolledReportHost>,
    ) -> Result<(), LabError> {
        let named=self.named_custody.as_ref().ok_or_else(||invalid("OLMo reporting needs named TLS socket and sealed inputs"))?;
        let lease=store.attach_olmo_report_route_for_host(self.listener.try_clone().map_err(|_|storage())?,Arc::clone(named),&self.certificate_chain,translation,enrolled_host)?;
        self.olmo_lease=Some(lease);Ok(())
    }
    pub fn qualify(&self, verifier: FixedWorkerVerifier) -> Result<RemoteWorkerIngress, LabError> {
        if let Some(custody) = &self.named_custody {
            custody.check_held()?;
            verifier.require_named_tls_custody(custody)?;
        }
        let verifier = verifier.qualify_sandbox_ingress(
            self.listener.as_fd(),
            &self.certificate,
            &self.key_sha256,
            &self.config_sha256,
        )?;
        if let Some(custody) = &self.named_custody {
            custody.check_held()?;
        }
        RemoteWorkerIngress::qualified_sandbox(verifier)
    }
    pub async fn serve(
        self,
        worker: WorkerOnlyRouter,
        mut shutdown: watch::Receiver<bool>,
    ) -> Result<(), LabError> {
        if let Some(custody) = &self.named_custody {
            custody.check_held()?;
        }
        #[cfg(target_os="linux")]
        match (&self.olmo_lease,&worker.1) {
            (Some(lease),Some(route)) if lease.matches_route(route)=>(),
            (None,None)=>(),
            _=>return Err(invalid("The OLMo report TLS listener and actual worker router must belong to the same Store")),
        }
        let named_custody = self.named_custody;
        #[cfg(target_os="linux")]
        let witness_routes=self.olmo_lease.as_ref().and_then(|lease|lease.translation_witness())
            .map(|w|(w.clone(),worker.0.clone().merge(crate::olmo_publication::witness_route(w))));
        let listener = TcpListener::from_std(self.listener).map_err(|_| storage())?;
        #[cfg(target_os="linux")]
        let _report_lifetime=self.olmo_lease.as_ref().map(|l|l.enter()).transpose()?;
        let acceptor = TlsAcceptor::from(self.tls);
        let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
        let handshakes = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        let mut tasks = JoinSet::new();
        loop {
            if let Some(custody) = &named_custody {
                custody.check_held()?;
            }
            tokio::select! {
                biased;
                _ = wait_shutdown(&mut shutdown) => break,
                Some(_) = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = listener.accept() => {
                    let (stream, peer) = accepted.map_err(|_| storage())?;
                    if let Some(custody) = &named_custody { custody.check_held()?; }
                    let Ok(connection_slot) = connections.clone().try_acquire_owned() else { drop(stream); continue; };
                    let Ok(handshake_slot) = handshakes.clone().try_acquire_owned() else { drop(stream); continue; };
                    let acceptor = acceptor.clone();
                    let router = worker.0.clone();
                    #[cfg(target_os="linux")]
                    let router = match &witness_routes {
                        Some((w,routes)) if w.selected_peer(peer) =>
                            routes.clone().layer(axum::Extension(crate::olmo_publication::TransportPeer(peer))),
                        _ => router,
                    };
                    let custody = named_custody.clone();
                    tasks.spawn(async move {
                        let _connection_slot = connection_slot;
                        if custody.as_ref().is_some_and(|held| held.check_held().is_err()) { return; }
                        let deadline = Instant::now() + LIFETIME;
                        let io = DeadlineIo::new(stream, IDLE, deadline);
                        let Ok(Ok(tls)) = tokio::time::timeout(HANDSHAKE, acceptor.accept(io)).await else { return; };
                        if custody.as_ref().is_some_and(|held| held.check_held().is_err()) { return; }
                        drop(handshake_slot);
                        let tower = TowerToHyperService::new(router);
                        let service = service_fn(move |request: hyper::Request<Incoming>| {
                            tower.call(request.map(|body| DeadlineBody::new(body, BODY)))
                        });
                        let mut http = http1::Builder::new();
                        http.timer(TokioTimer::new()).header_read_timeout(HEADER)
                            .max_headers(32).max_buf_size(16 * 1024).keep_alive(false).pipeline_flush(false);
                        // No with_upgrades(): only one HTTP/1 request per connection.
                        let connection = http.serve_connection(TokioIo::new(tls), service);
                        let _ = tokio::time::timeout_at(deadline, connection).await;
                    });
                }
            }
        }
        #[cfg(target_os="linux")]
        drop(_report_lifetime);
        drop(listener);
        if tokio::time::timeout(DRAIN, async { while tasks.join_next().await.is_some() {} })
            .await
            .is_err()
        {
            tasks.abort_all();
            while tasks.join_next().await.is_some() {}
        }
        Ok(())
    }
}

/// Only this crate's fixed composition can construct the public-listener Router.
pub struct WorkerOnlyRouter(pub(crate) Router,pub(crate) Option<Arc<()>>);
pub(crate) async fn wait_shutdown(receiver: &mut watch::Receiver<bool>) {
    while !*receiver.borrow() {
        if receiver.changed().await.is_err() {
            break;
        }
    }
}

struct DeadlineIo<T> {
    inner: T,
    idle: Duration,
    total: Pin<Box<Sleep>>,
    read: Pin<Box<Sleep>>,
    write: Pin<Box<Sleep>>,
    read_waiting: bool,
    write_waiting: bool,
}
impl<T> DeadlineIo<T> {
    fn new(inner: T, idle: Duration, deadline: Instant) -> Self {
        Self {
            inner,
            idle,
            total: Box::pin(tokio::time::sleep_until(deadline)),
            read: Box::pin(tokio::time::sleep(idle)),
            write: Box::pin(tokio::time::sleep(idle)),
            read_waiting: false,
            write_waiting: false,
        }
    }
    fn blocked(&mut self, cx: &mut Context<'_>, reading: bool) -> bool {
        let (timer, waiting) = if reading {
            (&mut self.read, &mut self.read_waiting)
        } else {
            (&mut self.write, &mut self.write_waiting)
        };
        if !*waiting {
            timer.as_mut().reset(Instant::now() + self.idle);
            *waiting = true;
        }
        timer.as_mut().poll(cx).is_ready()
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for DeadlineIo<T> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.total.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(timed_out()));
        }
        let result = Pin::new(&mut this.inner).poll_read(cx, buffer);
        if result.is_pending() {
            if this.blocked(cx, true) {
                return Poll::Ready(Err(timed_out()));
            }
        } else {
            this.read_waiting = false;
        }
        result
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for DeadlineIo<T> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.total.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(timed_out()));
        }
        let result = Pin::new(&mut this.inner).poll_write(cx, bytes);
        if result.is_pending() {
            if this.blocked(cx, false) {
                return Poll::Ready(Err(timed_out()));
            }
        } else {
            this.write_waiting = false;
        }
        result
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.total.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(timed_out()));
        }
        let result = Pin::new(&mut this.inner).poll_flush(cx);
        if result.is_pending() {
            if this.blocked(cx, false) {
                return Poll::Ready(Err(timed_out()));
            }
        } else {
            this.write_waiting = false;
        }
        result
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
struct DeadlineBody<B> {
    inner: Pin<Box<B>>,
    timer: Pin<Box<Sleep>>,
    failed: bool,
}
impl<B> DeadlineBody<B> {
    fn new(inner: B, duration: Duration) -> Self {
        Self {
            inner: Box::pin(inner),
            timer: Box::pin(tokio::time::sleep(duration)),
            failed: false,
        }
    }
}
impl<B: HttpBody> HttpBody for DeadlineBody<B>
where
    B::Error: Into<BoxError>,
{
    type Data = B::Data;
    type Error = BoxError;
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();
        if this.failed {
            return Poll::Ready(None);
        }
        if this.timer.as_mut().poll(cx).is_ready() {
            this.failed = true;
            return Poll::Ready(Some(Err(Box::new(timed_out()))));
        }
        this.inner
            .as_mut()
            .poll_frame(cx)
            .map(|v| v.map(|r| r.map_err(Into::into)))
    }
    fn is_end_stream(&self) -> bool {
        self.failed || self.inner.is_end_stream()
    }
    fn size_hint(&self) -> SizeHint {
        if self.failed {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}

#[cfg(test)]
#[path = "worker_tls_tests.rs"]
mod tests;
