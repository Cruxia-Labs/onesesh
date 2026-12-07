//! Canonical messages exchanged with the fixed OCI publisher. These records
//! describe an attempt. Only fresh Rust consumption releases the publisher.
use super::{need, object, record, refused, registry_policy, Reference};
use crate::{registry_protocol::Context, Receipt};
use lab_core::{admin_registry as ar, LabError};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(super) const PROFILE: &str = "olmo-oci-registry-publication/1";
pub(super) const MAX_FRAME: usize = 64 * 1024;
pub(super) const SOURCE: &str = include_str!("../../../../src/research_lab/olmo_oci_publication.py");
const ECR_SOURCE: &str = include_str!("../../../../src/research_lab/olmo_oci_publication_v2.py");
const INDEX: &str = "ff4877d382d3ddeffdca862ae5770ad52285aae753ec2ab00e4bae5e7120e3d5";
const MANIFEST: &str = "8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";
const CONFIG: &str = "4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7";
const ARCHIVE: &str = "82412723694d96fc159b0a7baa43b4bb5d674625c7c8daff925d2f82d0b2c3e8";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Protocol { Legacy, Ecr }

impl Protocol {
    pub(crate) fn from_sender(digest: &str) -> Result<Self, LabError> {
        [Self::Legacy, Self::Ecr].into_iter()
            .find(|p| registry_policy::hash(p.source().as_bytes()) == digest)
            .ok_or_else(refused)
    }

    fn from_profile(profile: &str) -> Result<Self, LabError> {
        match profile {
            PROFILE => Ok(Self::Legacy),
            "olmo-oci-registry-publication/2" => Ok(Self::Ecr),
            _ => Err(refused()),
        }
    }

    pub(crate) fn source(self) -> &'static str {
        match self { Self::Legacy => SOURCE, Self::Ecr => ECR_SOURCE }
    }

    pub(crate) fn profile(self) -> &'static str {
        match self { Self::Legacy => PROFILE, Self::Ecr => "olmo-oci-registry-publication/2" }
    }

    pub(super) fn operation(self, ctx: &Context) -> Result<String, LabError> {
        Ok(registry_policy::hash(&record(&json!([self.profile(),ctx.generation,ctx.execution_id,ctx.attempt_id]))?))
    }
}

fn target(protocol: Protocol) -> Value {
    json!({"profile":protocol.profile(),"archive_sha256":ARCHIVE,"archive_bytes":4_247_121_920u64,
        "index_sha256":INDEX,"manifest_sha256":MANIFEST,"config_sha256":CONFIG,"platform":"linux/amd64",
        "repository":format!("{}.dkr.ecr.{}.amazonaws.com/{}",ar::ACCOUNT,ar::REGION,ar::REPOSITORY),
        "tag":format!("sha256-{MANIFEST}"),"layer_bytes":4_247_097_689u64})
}

pub(super) fn check_declaration(d: &ar::Declaration) -> Result<Protocol, LabError> {
    ar::validate_declaration(d)?;
    let t = &d.target;
    need(d.profile == ar::OCI_PROFILE && d.schema_version == 2 && d.image_qualification_sha256 == ARCHIVE
        && t.local_image_id == format!("sha256:{INDEX}") && t.manifest_digest == format!("sha256:{MANIFEST}")
        && t.config_digest == format!("sha256:{CONFIG}") && t.destination_tag == format!("sha256-{MANIFEST}"))?;
    Protocol::from_sender(&d.sender_source_sha256)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Request {
    kind: String, profile: String, pub(super) context: Context, target: Value,
    pub(super) selection_sha256: String, pub(super) credential_sha256: String,
    pub(super) expires_unix_seconds: u64, pub(super) reservation_nano_usd: u64,
}
impl Request {
    pub(super) fn new(protocol: Protocol, context: Context, selection: &str, credential: &str, expires: u64, reservation: u64)
        -> Result<Self, LabError> {
        for digest in [selection, credential] { lab_core::validate_digest(digest)?; }
        need(expires > 0 && (1..=2_000_000_000).contains(&reservation))?;
        Ok(Self { kind:"prepare".into(), profile:protocol.profile().into(), context, target:target(protocol),
            selection_sha256:selection.into(), credential_sha256:credential.into(),
            expires_unix_seconds:expires, reservation_nano_usd:reservation })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Prepared {
    kind: String, profile: String, challenge: String, pub(super) prepare: Request,
}
impl Prepared {
    pub(super) fn protocol(&self) -> Result<Protocol, LabError> {
        Protocol::from_profile(&self.profile)
    }

    pub(super) fn parse(raw: &[u8]) -> Result<Self, LabError> {
        need(raw.len() <= MAX_FRAME)?;
        let p: Self = object(raw)?;
        lab_core::validate_digest(&p.challenge)?;
        let req = &p.prepare;
        need(p.kind == "prepared" &&
            *req == Request::new(p.protocol()?, req.context.clone(), &req.selection_sha256, &req.credential_sha256,
                req.expires_unix_seconds, req.reservation_nano_usd)?)?;
        Ok(p)
    }
}

pub(super) fn release(raw: &[u8], receipt: &Receipt) -> Result<Vec<u8>, LabError> {
    let protocol = Prepared::parse(raw)?.protocol()?;
    lab_core::validate_id(&receipt.command_id)?;
    lab_core::validate_digest(&receipt.request_hash)?;
    lab_core::validate_digest(&receipt.head)?;
    need(receipt.sequence > 0)?;
    record(&json!({"kind":"release","profile":protocol.profile(),"preparation_sha256":registry_policy::hash(raw),
        "consumption":{"command_id":receipt.command_id,"request_hash":receipt.request_hash,
        "sequence":receipt.sequence,"head":receipt.head}}))
}

pub(super) fn verify_report(value: &Value, prepared: &[u8], released: &[u8], selected_bound: u64)
    -> Result<(), LabError> {
    let profile = Prepared::parse(prepared)?.protocol()?.profile();
    let release: Value = object(released)?;
    let preparation_sha256 = registry_policy::hash(prepared);
    need(release["kind"] == "release" && release["profile"] == profile
        && release["preparation_sha256"] == preparation_sha256)?;
    let mut report = value.clone();
    let body = report.as_object_mut().ok_or_else(refused)?;
    let private = body.remove("private_report").ok_or_else(refused)?;
    let n = body.get("request_count").and_then(Value::as_u64).ok_or_else(refused)?;
    let outcome = body.get("outcome").and_then(Value::as_str).ok_or_else(refused)?;
    let last = body.get("last_response_or_release_sha256").and_then(Value::as_str).ok_or_else(refused)?;
    lab_core::validate_digest(last)?;
    need(n <= 600 && matches!(outcome, "published_readback" | "unknown" | "present_reconcile")
        && (n > 0 || outcome == "unknown"))?;
    let accepted = json!({"name":"accepted.json","sha256":registry_policy::hash(released),"size_bytes":released.len()});
    let expected = json!({"kind":"report","profile":profile,"preparation_sha256":preparation_sha256,
        "accepted":accepted,"last_response_or_release_sha256":last,"request_count":n,"outcome":outcome,
        "readback_candidate":outcome=="published_readback","automatic_retry":false,"financial_authority":false});
    let bytes = record(&expected)?;
    need(bytes.len() as u64 <= selected_bound && report == expected &&
        private == json!({"name":"report.json","sha256":registry_policy::hash(&bytes),"size_bytes":bytes.len()}))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Observation {
    pub(super) profile: String, pub(super) preparation_sha256: String,
    pub(super) release: Reference, pub(super) response: Option<Reference>,
}

#[cfg(test)]
mod tests {
    use super::*;
    fn context() -> Context {
        let h="ab".repeat(32);
        Context{generation:"generated".into(),session_sha256:h.clone(),execution_id:"run".into(),attempt_id:"a".into(),
            worker_id:"w".into(),specification_id:h.clone(),request_sha256:h.clone(),declaration_sha256:h.clone(),
            instrument_sha256:h.clone(),enrollment_id:h.clone(),cost_policy_sha256:h.clone(),owner_id:"lab".into(),directive_sha256:h}
    }
    #[test]
    fn preparation_binds_image_credential_and_finite_reservation_separately_from_the_committed_release() {
        let context=context();
        let h="cd".repeat(32);
        let protocol=Protocol::Legacy;
        let request=Request::new(protocol,context.clone(),&h,&h,2000,2_000_000_000).unwrap();
        let original=json!({"kind":"prepared","profile":PROFILE,"challenge":h,"prepare":request});
        let raw=record(&original).unwrap();
        assert!(Prepared::parse(&raw).is_ok());
        assert!(Request::new(protocol,context.clone(),&h,&h,2000,2_000_000_001).is_err());
        for (key,value) in [("target",json!({"tag":"latest"})),("credential_sha256",json!("absent")),("kind",json!("release"))]{
            let mut bad=original.clone();
            bad["prepare"][key]=value;
            assert!(Prepared::parse(&record(&bad).unwrap()).is_err());
        }
        let c=Receipt{command_id:"consumption".into(),request_hash:h.clone(),sequence:561,head:h.clone(),outcome:json!({})};
        let wire=release(&raw,&c).unwrap();
        let frame:Value=object(&wire).unwrap();
        assert_eq!(frame["consumption"]["sequence"],561);
        assert_eq!(frame["preparation_sha256"],registry_policy::hash(&raw));
        let mut restarted=context.clone();
        restarted.session_sha256="12".repeat(32);
        assert_eq!(protocol.operation(&context).unwrap(),protocol.operation(&restarted).unwrap());
        restarted.attempt_id="another-attempt".into();
        assert_ne!(protocol.operation(&context).unwrap(),protocol.operation(&restarted).unwrap());
    }

    #[test]
    fn original_sender_bytes_select_python_conformant_frames_and_separate_captures() {
        let h = "cd".repeat(32);
        let consumed = Receipt { command_id:"consumption".into(), request_hash:h.clone(), sequence:561,
            head:h.clone(), outcome:json!({}) };
        assert_eq!(Protocol::from_sender("e9f0b458da2834409d9c97ae8e36909539ed84f3094aab5b91b054bbf6035522").unwrap(), Protocol::Legacy);
        assert_eq!(Protocol::from_sender("e09fcd557d7c73d54240187f911c671a162d575bae46e49b6568647719c9bdff").unwrap(), Protocol::Ecr);
        // Derived independently with each Python sender's original TARGET, record() and sha().
        for (protocol, other, vectors) in [
            (Protocol::Legacy, Protocol::Ecr, [
                "09a71810adfdef30477fb58ab7fb341153c22fbdfada905a725000e89e54d248",
                "29c911eea9fe4f039e09aa4f9d1946a4578e7a6b4d99cd8dff4f7b96a8679bd5",
                "af1dd71a23fa10af39683d6c902c0752119ab46f0b5b77db053ab66529cfbe27",
                "61e8d2b966287171cab8a06f7366537597b5d9a1455504eb6b23a1a0d6ca4731",
                "e2655eca37787f19f791cf20aa900cd8727cfd35b8b685b0ddfa11b7030b1733"]),
            (Protocol::Ecr, Protocol::Legacy, [
                "caace028bcc0883fda1868d53adad3a2e42fe3ed0b83f106146f8053a7ab37bf",
                "808bc76b1a7aca2cf36de2363c5e62b4ce0fa52da5f528eda31302ed494cd19f",
                "815095089fa551ad9a2014929bdafea7755eb09a4b31c453e63e473c7320a13e",
                "815c96f586e4d6e5eeb5ead7e556834595cd81315b84447a9df5538f46cf04f6",
                "9193d5919a781ba1e3d5bdbdd50500a1774a4498ded92c36283ce0ab60f96f00"]),
        ] {
            let sender_digest = registry_policy::hash(protocol.source().as_bytes());
            assert_eq!(Protocol::from_sender(&sender_digest).unwrap(), protocol);
            assert!(Protocol::from_sender(&registry_policy::hash(protocol.profile().as_bytes())).is_err());
            let profile = protocol.profile();
            let request = Request::new(protocol, context(), &h, &h, 2000, 2_000_000_000).unwrap();
            assert_eq!(registry_policy::hash(&record(&request).unwrap()), vectors[0]);
            let prepared = json!({"kind":"prepared","profile":profile,"challenge":h,"prepare":request});
            let raw = record(&prepared).unwrap();
            assert_eq!(registry_policy::hash(&raw), vectors[1]);
            assert_eq!(protocol.operation(&context()).unwrap(), vectors[2]);
            for path in ["/profile", "/prepare/profile", "/prepare/target/profile"] {
                let mut mixed = prepared.clone();
                *mixed.pointer_mut(path).unwrap() = json!(other.profile());
                assert!(Prepared::parse(&record(&mixed).unwrap()).is_err());
            }
            let released = release(&raw, &consumed).unwrap();
            assert_eq!(registry_policy::hash(&released), vectors[3]);
            let mut report = json!({"kind":"report","profile":profile,"preparation_sha256":vectors[1],
                "accepted":{"name":"accepted.json","sha256":vectors[3],"size_bytes":released.len()},
                "last_response_or_release_sha256":vectors[3],"request_count":0,"outcome":"unknown",
                "readback_candidate":false,"automatic_retry":false,"financial_authority":false});
            let private = record(&report).unwrap();
            report["private_report"] = json!({"name":"report.json","sha256":registry_policy::hash(&private),"size_bytes":private.len()});
            assert_eq!(registry_policy::hash(&record(&report).unwrap()), vectors[4]);
            let mut mixed_release:Value = object(&released).unwrap();
            mixed_release["profile"] = json!(other.profile());
            assert!(verify_report(&report, &raw, &record(&mixed_release).unwrap(), MAX_FRAME as u64).is_err());
            assert!(verify_report(&report, &raw, &released, MAX_FRAME as u64).is_ok());
            #[cfg(target_os="linux")]
            {
                use super::super::{registry_oci_channel, retain};
                let tmp = tempfile::tempdir().unwrap();
                let archives = lab_artifacts::ArchiveStore::create(&tmp.path().join("evidence")).unwrap();
                let release_ref = retain(&archives, &released).unwrap();
                let mut capture = json!({"profile":profile,"preparation_sha256":vectors[1],"release":release_ref,
                    "response":retain(&archives,&record(&report).unwrap()).unwrap()});
                let check = |capture:&Value| {
                    registry_oci_channel::verify_result(&record(capture).unwrap(), &raw, &consumed, &archives, MAX_FRAME as u64)
                };
                assert!(check(&capture).is_ok());
                report["profile"] = json!(other.profile());
                capture["response"] = json!(retain(&archives,&record(&report).unwrap()).unwrap());
                assert!(check(&capture).is_err());
                capture["response"] = Value::Null;
                assert!(check(&capture).is_ok());
                capture["profile"] = json!(other.profile());
                assert!(check(&capture).is_err());
            }
        }
    }
}
