//! Physical lifetime of the in-process report TLS server for one OLMo activation.
//! Restart requires the original named listening socket, sealed key and enrolled CA again.
use super::invalid;
pub use crate::olmo_lightsail_ports::EnrolledReportHost;
use crate::{storage, systemd_inputs::NamedTlsCustody, SqlReader, Store};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::{activation, olmo, LabError};
use serde_json::Value;
use std::{
    collections::VecDeque,
    io::Read,
    net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio_rustls::rustls::{
    self,
    client::danger::ServerCertVerifier,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime},
};

pub struct ServingLease(Arc<AtomicBool>, Arc<()>, Option<TranslationWitness>);
pub struct ServingGuard(Arc<AtomicBool>);

/// Root selects the original GetInstance response and the operator's external
/// source address. Ingress qualification uses the existing private owner.
pub struct LightsailTranslation {
    pub instance_response: Vec<u8>,
    pub witness_ipv4: Ipv4Addr,
    pub worker_egress_ipv4_cidrs: Vec<String>,
}

#[derive(Clone)]
pub struct TranslationWitness(Arc<WitnessState>);
struct WitnessState {
    authority: String,
    peer: Ipv4Addr,
    state: Mutex<WitnessReceipts>,
}
#[derive(Default)]
struct WitnessReceipts {
    pending: VecDeque<(String, Instant)>,
    observed: Option<Instant>,
}
impl TranslationWitness {
    fn new(authority: String, peer: Ipv4Addr) -> Self {
        Self(Arc::new(WitnessState {
            authority,
            peer,
            state: Mutex::default(),
        }))
    }
    pub fn selected_peer(&self, peer: SocketAddr) -> bool {
        peer.ip() == IpAddr::V4(self.0.peer)
    }
    /// Called after the TLS server has obtained the actual TCP peer from accept().
    /// No forwarded address or caller-supplied socket identity enters this check.
    pub fn observe(&self, peer: SocketAddr, authority: &str) -> Result<[u8; 32], LabError> {
        if !self.selected_peer(peer) || authority != self.0.authority {
            return Err(invalid("OLMo translated TLS witness differs"));
        }
        let mut receipt = [0u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut receipt))
            .map_err(storage)?;
        let mut state = self.0.state.lock().map_err(storage)?;
        if state.pending.len() >= 4 {
            state.pending.pop_front();
        }
        state
            .pending
            .push_back((sagrada_lab::sha256(&receipt), Instant::now()));
        Ok(receipt)
    }
    fn confirm(&self, digest: &str) -> Result<(), LabError> {
        lab_core::validate_digest(digest)?;
        let mut state = self.0.state.lock().map_err(storage)?;
        let Some(index) = state
            .pending
            .iter()
            .position(|(h, t)| h == digest && t.elapsed() < Duration::from_secs(120))
        else {
            return Err(invalid(
                "OLMo external report route observation missing, expired or already consumed",
            ));
        };
        let (_, at) = state
            .pending
            .remove(index)
            .ok_or_else(|| invalid("OLMo external observation changed"))?;
        state.observed = Some(at);
        Ok(())
    }
    fn require_confirmed(&self) -> Result<(), LabError> {
        if self.0.state.lock().map_err(storage)?.observed.is_none() {
            return Err(invalid(
                "OLMo translated TLS requires the operator's external route observation",
            ));
        }
        Ok(())
    }
}
impl ServingLease {
    /// Disposable loopback endpoint for exercising the real TLS/HTTP server.
    /// This fixture has no Store, campaign, key custody or financial authority.
    #[cfg(feature = "olmo-probe-rehearsal")]
    pub fn generated_loopback(authority: String) -> (Self, Arc<()>) {
        let route = Arc::new(());
        let witness = TranslationWitness::new(authority, Ipv4Addr::LOCALHOST);
        (
            Self(
                Arc::new(AtomicBool::new(false)),
                route.clone(),
                Some(witness),
            ),
            route,
        )
    }
    pub fn translation_witness(&self) -> Option<TranslationWitness> {
        self.2.clone()
    }
    pub fn matches_route(&self, marker: &Arc<()>) -> bool {
        Arc::ptr_eq(&self.1, marker)
    }
    pub fn enter(&self) -> Result<ServingGuard, LabError> {
        self.0
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| invalid("OLMo TLS server already running"))?;
        Ok(ServingGuard(Arc::clone(&self.0)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn translated_receipts_are_origin_bound_one_use_fresh_and_local_to_the_listener() {
        let w = TranslationWitness::new("report.test:443".into(), Ipv4Addr::new(71, 2, 3, 4));
        let peer = "71.2.3.4:55001".parse().unwrap();
        assert!(w.require_confirmed().is_err());
        assert!(w
            .observe("127.0.0.1:3001".parse().unwrap(), "report.test:443")
            .is_err());
        assert!(w.observe(peer, "other.test:443").is_err());
        let raw = w.observe(peer, "report.test:443").unwrap();
        let hash = sagrada_lab::sha256(&raw);
        assert!(w.require_confirmed().is_err());
        assert!(
            TranslationWitness::new("report.test:443".into(), Ipv4Addr::new(71, 2, 3, 4))
                .confirm(&hash)
                .is_err()
        );
        assert!(w.confirm(&"0".repeat(64)).is_err());
        w.confirm(&hash).unwrap();
        assert!(w.confirm(&hash).is_err());
        w.require_confirmed().unwrap();
        w.0.state.lock().unwrap().observed = Some(Instant::now() - Duration::from_secs(3600));
        w.require_confirmed().unwrap();
        let expired = w.observe(peer, "report.test:443").unwrap();
        w.0.state.lock().unwrap().pending.back_mut().unwrap().1 =
            Instant::now() - Duration::from_secs(121);
        assert!(w.confirm(&sagrada_lab::sha256(&expired)).is_err());
    }
}
impl Drop for ServingGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}
pub(crate) struct Qualified {
    route: Arc<()>,
    socket: TcpListener,
    custody: Arc<NamedTlsCustody>,
    serving: Arc<AtomicBool>,
    activation: String,
    generation: String,
    endpoint: String,
    address: SocketAddr,
    host: String,
    verifier: Arc<rustls::client::WebPkiServerVerifier>,
    chain: Vec<CertificateDer<'static>>,
    ca: Vec<u8>,
    translation: Option<TranslationWitness>,
}
fn trust(pem: &[u8]) -> Result<rustls::RootCertStore, LabError> {
    let raw = std::str::from_utf8(pem).map_err(storage)?;
    if raw.len() > 65536 {
        return Err(invalid("OLMo report CA bound"));
    }
    let mut rest = raw.trim();
    let mut store = rustls::RootCertStore::empty();
    while !rest.is_empty() {
        let body = rest
            .strip_prefix("-----BEGIN CERTIFICATE-----")
            .ok_or_else(|| invalid("OLMo report CA format"))?;
        let (der, next) = body
            .split_once("-----END CERTIFICATE-----")
            .ok_or_else(|| invalid("OLMo report CA truncation"))?;
        let der = STANDARD
            .decode(der.split_whitespace().collect::<String>())
            .map_err(storage)?;
        store.add(CertificateDer::from(der)).map_err(storage)?;
        if store.len() > 4 {
            return Err(invalid("OLMo report CA bundle size"));
        }
        rest = next.trim();
    }
    if store.is_empty() {
        return Err(invalid("OLMo report trust root missing"));
    }
    Ok(store)
}
impl Qualified {
    fn verify(&self) -> Result<(), LabError> {
        self.custody.check_held()?;
        if self.socket.local_addr().map_err(storage)? != self.address {
            return Err(invalid("OLMo TLS socket address changed"));
        }
        let name = ServerName::try_from(self.host.as_str()).map_err(storage)?;
        self.verifier
            .verify_server_cert(
                &self.chain[0],
                &self.chain[1..],
                &name,
                &[],
                UnixTime::now(),
            )
            .map_err(|_| invalid("OLMo report certificate hostname, time or CA differs"))?;
        Ok(())
    }
    pub(crate) fn current(
        &self,
        activation: &str,
        generation: &str,
        endpoint: &str,
    ) -> Result<&[u8], LabError> {
        if self.activation != activation
            || self.generation != generation
            || self.endpoint != endpoint
            || !self.serving.load(Ordering::Acquire)
        {
            return Err(invalid(
                "OLMo report TLS serving lifetime or active selection differs",
            ));
        }
        self.verify()?;
        Ok(&self.ca)
    }
    /// Chargeable starts need the confirmed route for the current service
    /// invocation. A consumed stage keeps its scoped reporting and collection
    /// path throughout model loading, updates, and restoration.
    pub(crate) fn for_admission(
        &self,
        activation: &str,
        generation: &str,
        endpoint: &str,
    ) -> Result<&[u8], LabError> {
        let ca = self.current(activation, generation, endpoint)?;
        if let Some(witness) = &self.translation {
            witness.require_confirmed()?;
        }
        Ok(ca)
    }
}
impl Store {
    pub fn check_olmo_startup_receivers(
        &self,
        receivers: &[super::native_socket::OlmoProbeSocket],
    ) -> Result<(), LabError> {
        let (_, a) = activation::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("OLMo startup activation missing"))?;
        let [activation::Capability::Olmo { campaign, .. }] = a.document.capabilities.as_slice()
        else {
            return Err(invalid("OLMo startup campaign missing"));
        };
        let campaign=self.path_window().map_or(campaign,|w|&w.campaign);
        if receivers.len() != 5 {
            return Err(invalid("All enrolled OLMo receivers required"));
        }
        for socket in receivers {
            let stage = &campaign.stages[&socket.role()];
            if socket.generation() != a.document.target_generation
                || socket.config_sha256() != stage.sender_release_sha256
                || socket.deployment_sha256() != stage.deployment_sha256
            {
                return Err(invalid(
                    "OLMo startup receiver differs from active campaign",
                ));
            }
            socket.check_current()?;
        }
        Ok(())
    }

    pub fn olmo_publication_route_marker(&self) -> Option<Arc<()>> {
        self.olmo_listener.as_ref().map(|l| l.route.clone())
    }
    pub fn attach_olmo_publication_listener(
        &mut self,
        socket: TcpListener,
        custody: Arc<NamedTlsCustody>,
        certificates: &[Vec<u8>],
    ) -> Result<ServingLease, LabError> {
        self.attach_olmo_report_route(socket, custody, certificates, None)
    }
    pub fn attach_olmo_report_route(
        &mut self,
        socket: TcpListener,
        custody: Arc<NamedTlsCustody>,
        certificates: &[Vec<u8>],
        translation: Option<LightsailTranslation>,
    ) -> Result<ServingLease, LabError> {
        self.attach_olmo_report_route_for_host(socket, custody, certificates, translation, None)
    }

    pub fn attach_olmo_report_route_for_host(
        &mut self,
        socket: TcpListener,
        custody: Arc<NamedTlsCustody>,
        certificates: &[Vec<u8>],
        translation: Option<LightsailTranslation>,
        enrolled_host: Option<&EnrolledReportHost>,
    ) -> Result<ServingLease, LabError> {
        if self.olmo_listener.is_some() {
            return Err(invalid("OLMo report listener already selected"));
        }
        let (_, active) = activation::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("OLMo report activation missing"))?;
        let [activation::Capability::Olmo { campaign, .. }] =
            active.document.capabilities.as_slice()
        else {
            return Err(invalid("OLMo report campaign required"));
        };
        let campaign=self.path_window().map_or(campaign,|w|&w.campaign);
        let selection = &campaign.stages[&olmo::Role::Writer];
        let raw = self
            .private_archives
            .read(&selection.sender_release_sha256)
            .map_err(storage)?;
        let sender = lab_core::decode_record_json(&raw)?;
        let d = &sender["deployment"];
        let (ep, cidr) = super::olmo_numerical::endpoint(d)?;
        let end = &d["publication_endpoint"];
        for role in [olmo::Role::ReadUpdate2, olmo::Role::ReadUpdate3] {
            let reader = &campaign.stages[&role];
            let raw = self
                .private_archives
                .read(&reader.sender_release_sha256)
                .map_err(storage)?;
            let release = lab_core::decode_record_json(&raw)?;
            if sagrada_lab::sha256(&raw) != reader.sender_release_sha256
                || super::olmo_numerical::endpoint(&release["deployment"])?
                    != (ep.clone(), cidr.clone())
            {
                return Err(invalid(
                    "OLMo writer and readers must select the same report address and TLS endpoint",
                ));
            }
        }
        let ca = self
            .private_archives
            .read(end["ca_sha256"].as_str().unwrap_or_default())
            .map_err(storage)?;
        if sagrada_lab::sha256(&raw) != selection.sender_release_sha256
            || sagrada_lab::sha256(&ca) != end["ca_sha256"]
        {
            return Err(invalid("OLMo report enrolled originals differ"));
        }
        let address = socket.local_addr().map_err(storage)?;
        let ip: Ipv4Addr = cidr.trim_end_matches("/32").parse().map_err(storage)?;
        if end["port"].as_u64() != Some(u64::from(address.port())) {
            return Err(invalid("OLMo listener requires its enrolled port"));
        }
        let translation = match (address.ip(),translation) {
            (IpAddr::V4(bind),None) if bind == ip && enrolled_host.is_none() => None,
            (IpAddr::V4(bind),Some(selection)) if bind != ip => {
                let target = match enrolled_host {
                    Some(host) => host.for_activation(&active.document.target_generation, &active.activation_id)?,
                    None => crate::olmo_lightsail_ports::ORIGINAL_INSTANCE,
                };
                crate::olmo_lightsail_ports::verify_instance(target, &selection.instance_response, ip, bind, address.port(),
                    selection.witness_ipv4, &selection.worker_egress_ipv4_cidrs, SystemTime::now())?;
                let authority = format!("{}:{}", end["host"].as_str().ok_or_else(||invalid("OLMo report host missing"))?, address.port());
                Some(TranslationWitness::new(authority,selection.witness_ipv4))
            },
            _ => return Err(invalid("OLMo bind address needs its exact enrolled IPv4 or a verified Lightsail translation")),
        };
        let config: Value = serde_json::from_slice(custody.config_bytes()?).map_err(storage)?;
        let expected = config["certificate_chain"]
            .as_array()
            .ok_or_else(|| invalid("Named TLS chain missing"))?;
        if config["schema_version"] != 2
            || config["profile"] != "rust_worker_tls_named_inputs_v2"
            || config["listener"] != address.to_string()
            || config["private_key_sha256"] != custody.key_sha256()
            || !(1..=4).contains(&certificates.len())
            || expected.len() != certificates.len()
            || expected
                .iter()
                .zip(certificates)
                .any(|(k, c)| k["sha256"] != sagrada_lab::sha256(c))
        {
            return Err(invalid(
                "OLMo report certificate chain or protected listener selection differs",
            ));
        }
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let verifier = rustls::client::WebPkiServerVerifier::builder_with_provider(
            Arc::new(trust(&ca)?),
            Arc::clone(&provider),
        )
        .build()
        .map_err(storage)?;
        let chain: Vec<_> = certificates
            .iter()
            .cloned()
            .map(CertificateDer::from)
            .collect();
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(custody.key_bytes()?.to_vec()));
        rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(storage)?
            .with_no_client_auth()
            .with_single_cert(chain.clone(), key)
            .map_err(|_| invalid("OLMo report named key and leaf differ"))?;
        let running = Arc::new(AtomicBool::new(false));
        let route = Arc::new(());
        let selected = Qualified {
            route: route.clone(),
            socket,
            custody,
            serving: running.clone(),
            generation: active.document.target_generation,
            activation: active.activation_id,
            endpoint: ep,
            address,
            host: end["host"].as_str().unwrap_or_default().into(),
            verifier,
            chain,
            ca,
            translation: translation.clone(),
        };
        selected.verify()?;
        self.olmo_listener = Some(selected);
        Ok(ServingLease(running, route, translation))
    }
    pub fn confirm_olmo_report_route(&self, receipt_sha256: &str) -> Result<Value, LabError> {
        let listener = self
            .olmo_listener
            .as_ref()
            .ok_or_else(|| invalid("OLMo report listener unavailable"))?;
        let (_, active) = activation::current(&SqlReader(&self.connection))?
            .ok_or_else(|| invalid("OLMo activation missing"))?;
        if !listener.serving.load(Ordering::Acquire)
            || listener.activation != active.activation_id
            || listener.generation != active.document.target_generation
        {
            return Err(invalid("OLMo report listener changed"));
        }
        listener.verify()?;
        listener
            .translation
            .as_ref()
            .ok_or_else(|| invalid("OLMo reporting has no translated route"))?
            .confirm(receipt_sha256)?;
        Ok(
            serde_json::json!({"schema":"olmo-report-ingress-confirmation/1","receipt_sha256":receipt_sha256,
            "activation_id":listener.activation,"generation":listener.generation,"dispatch_authorized":false}),
        )
    }
}
