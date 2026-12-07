//! Validate a digest-selected Lightsail GetInstance SDK response. The caller separately
//! authenticates the original and proves that the public TLS endpoint is reachable.
use lab_core::LabError;
use serde::Deserialize;
use std::net::Ipv4Addr;
use std::time::{Duration, SystemTime};

const INSTANCE_ARN: &str =
    "arn:aws:lightsail:us-east-2:005535963664:Instance/fd46d7ac-a361-4034-84f9-2d4ecb8ccdb3";
pub(crate) const ORIGINAL_INSTANCE: (&str, &str) = ("research-lab-alpha-002", INSTANCE_ARN);
const MAX_AGE: Duration = Duration::from_secs(15 * 60);

fn invalid(reason: &str) -> LabError {
    LabError::Invalid(format!("OLMo Lightsail GetInstance {reason}"))
}

/// Operator-selected identity kept separately from the fresh AWS response.
/// Its authority comes from the root-controlled startup input and active campaign.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnrolledReportHost {
    schema: String,
    instance_name: String,
    instance_arn: String,
    machine_id_sha256: String,
    activation_id: String,
    generation: String,
}

impl EnrolledReportHost {
    pub fn from_manager_record(bytes: &[u8], local_machine_id: &str) -> Result<Self, LabError> {
        let selection: Self = serde_json::from_value(lab_core::decode_record_json(bytes)?)
            .map_err(|_| invalid("report host document"))?;
        let id = local_machine_id.strip_suffix('\n').unwrap_or(local_machine_id);
        let name = selection.instance_name.as_bytes();
        if selection.schema != "olmo-lightsail-report-host/1"
            || id.len() != 32 || !id.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
            || id.bytes().all(|c| c == b'0')
            || sagrada_lab::sha256(id.as_bytes()) != selection.machine_id_sha256
            || name.is_empty() || name.len() > 63
            || !name[0].is_ascii_alphanumeric() || !name[name.len()-1].is_ascii_alphanumeric()
            || !name.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'-')
            || !selection.instance_arn.strip_prefix("arn:aws:lightsail:us-east-2:005535963664:Instance/")
                .is_some_and(valid_request_id)
        {
            return Err(invalid("report host enrollment"));
        }
        lab_core::validate_digest(&selection.activation_id)?;
        lab_core::validate_id(&selection.generation)?;
        Ok(selection)
    }

    pub(crate) fn for_activation(&self, generation: &str, activation: &str) -> Result<(&str, &str), LabError> {
        if self.generation != generation || self.activation_id != activation {
            return Err(invalid("report host belongs to another activation"));
        }
        Ok((&self.instance_name, &self.instance_arn))
    }
}

#[derive(Deserialize)]
struct Original {
    #[serde(rename = "ResponseMetadata")]
    metadata: Metadata,
    instance: Instance,
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(rename = "HTTPStatusCode")]
    status: u16,
    #[serde(rename = "RequestId")]
    request_id: String,
    #[serde(rename = "HTTPHeaders")]
    headers: Headers,
}

#[derive(Deserialize)]
struct Headers {
    date: String,
    #[serde(rename = "x-amzn-requestid")]
    request_id: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Instance {
    arn: String,
    name: String,
    resource_type: String,
    location: Location,
    public_ip_address: Ipv4Addr,
    private_ip_address: Ipv4Addr,
    state: State,
    networking: Networking,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Location {
    region_name: String,
}

#[derive(Deserialize)]
struct State {
    name: String,
    code: u16,
}

#[derive(Deserialize)]
struct Networking {
    ports: Vec<PortRule>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PortRule {
    access_direction: String,
    access_type: String,
    protocol: String,
    from_port: i32,
    to_port: i32,
    #[serde(default)]
    cidrs: Vec<String>,
}

impl PortRule {
    fn permits_tcp_port(&self, port: u16) -> bool {
        if self.access_direction != "inbound" || self.access_type != "public" {
            return false;
        }
        if self.protocol == "all" && self.from_port == -1 && self.to_port == -1 {
            return true;
        }
        matches!(self.protocol.as_str(), "tcp" | "all")
            && self.from_port >= 0
            && self.to_port <= i32::from(u16::MAX)
            && (self.from_port..=self.to_port).contains(&i32::from(port))
    }
}

// All intervals are inclusive. u64 keeps the endpoint after 255.255.255.255 representable.
type Interval = (u64, u64);
const WORLD: Interval = (0, u32::MAX as u64);

fn subnet(first: u32, prefix: u32) -> Interval {
    let first = u64::from(first);
    (first, first + (1_u64 << (32 - prefix)) - 1)
}

fn cidr(text: &str) -> Result<Interval, LabError> {
    let (address, prefix) = text.split_once('/').ok_or_else(|| invalid("IPv4 CIDR"))?;
    let address: Ipv4Addr = address.parse().map_err(|_| invalid("IPv4 CIDR"))?;
    let bits: u32 = prefix.parse().map_err(|_| invalid("IPv4 prefix"))?;
    if bits > 32 || prefix != bits.to_string() {
        return Err(invalid("IPv4 prefix"));
    }
    let address = u32::from(address);
    let mask = u32::MAX.checked_shl(32 - bits).unwrap_or(0);
    if address & !mask != 0 {
        return Err(invalid("CIDR with host bits"));
    }
    Ok(subnet(address, bits))
}

// Exclude special-purpose, unroutable and multicast space from concrete public sources.
// This profile also excludes IETF protocol assignments and deprecated 6to4 relay addresses.
fn public_unicast(range: Interval) -> bool {
    const SPECIAL: &[(u32, u32)] = &[
        (0x0000_0000, 8),
        (0x0a00_0000, 8),
        (0x6440_0000, 10),
        (0x7f00_0000, 8),
        (0xa9fe_0000, 16),
        (0xac10_0000, 12),
        (0xc000_0000, 24),
        (0xc000_0200, 24),
        (0xc058_6300, 24),
        (0xc0a8_0000, 16),
        (0xc612_0000, 15),
        (0xc633_6400, 24),
        (0xcb00_7100, 24),
        (0xe000_0000, 4),
        (0xf000_0000, 4),
    ];
    SPECIAL.iter().all(|&(first, prefix)| {
        let reserved = subnet(first, prefix);
        range.1 < reserved.0 || range.0 > reserved.1
    })
}

fn single(address: Ipv4Addr) -> Interval {
    let point = u64::from(u32::from(address));
    (point, point)
}

fn valid_request_id(id: &str) -> bool {
    id.len() == 36
        && id.bytes().enumerate().all(|(i, b)| match i {
            8 | 13 | 18 | 23 => b == b'-',
            _ => b.is_ascii_hexdigit(),
        })
        && id != "00000000-0000-0000-0000-000000000000"
}

fn merged(mut intervals: Vec<Interval>) -> Vec<Interval> {
    intervals.sort_unstable();
    let mut result: Vec<Interval> = Vec::new();
    for (first, last) in intervals {
        if let Some(tail) = result.last_mut() {
            if first <= tail.1 + 1 {
                tail.1 = tail.1.max(last);
                continue;
            }
        }
        result.push((first, last));
    }
    result
}

pub(crate) fn verify_instance(
    identity: (&str, &str),
    raw: &[u8],
    advertised: Ipv4Addr,
    bind: Ipv4Addr,
    port: u16,
    witness: Ipv4Addr,
    worker_cidrs: &[String],
    now: SystemTime,
) -> Result<(), LabError> {
    if raw.len() > 1024 * 1024 || worker_cidrs.is_empty() || worker_cidrs.len() > 1024 {
        return Err(invalid("original or source selection size"));
    }
    if port == 0
        || advertised == witness
        || !bind.is_private()
        || !public_unicast(single(advertised))
        || !public_unicast(single(witness))
    {
        return Err(invalid("endpoint or witness address"));
    }
    let original: Original = serde_json::from_slice(raw).map_err(|_| invalid("response shape"))?;
    let meta = original.metadata;
    let date = httpdate::parse_http_date(&meta.headers.date).map_err(|_| invalid("HTTP Date"))?;
    if meta.status != 200
        || !valid_request_id(&meta.request_id)
        || meta.request_id != meta.headers.request_id
        || httpdate::fmt_http_date(date) != meta.headers.date
        || now.duration_since(date).map_or(true, |age| age > MAX_AGE)
    {
        return Err(invalid("response identity, status or freshness"));
    }
    let instance = original.instance;
    if instance.arn != identity.1
        || instance.name != identity.0
        || instance.resource_type != "Instance"
        || instance.location.region_name != "us-east-2"
        || instance.state.name != "running"
        || instance.state.code != 16
        || instance.public_ip_address != advertised
        || instance.private_ip_address != bind
    {
        return Err(invalid("instance identity, state or addresses"));
    }
    let mut allowed = Vec::new();
    for rule in instance.networking.ports {
        if rule.permits_tcp_port(port) {
            for network in &rule.cidrs {
                allowed.push(cidr(network)?);
            }
        }
    }
    let allowed = merged(allowed);
    let covers = |range: Interval| {
        let i = allowed.partition_point(|&(_, last)| last < range.0);
        allowed
            .get(i)
            .is_some_and(|&(first, last)| first <= range.0 && last >= range.1)
    };
    if !covers(single(witness)) {
        return Err(invalid("TCP rules do not cover the external witness"));
    }
    for worker in worker_cidrs {
        let range = cidr(worker)?;
        if (range != WORLD && !public_unicast(range)) || !covers(range) {
            return Err(invalid(
                "TCP rules do not cover selected public worker CIDR",
            ));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};

    fn verify(raw: &[u8], advertised: Ipv4Addr, bind: Ipv4Addr, port: u16,
        witness: Ipv4Addr, workers: &[String], now: SystemTime) -> Result<(), LabError> {
        verify_instance(ORIGINAL_INSTANCE, raw, advertised, bind, port, witness, workers, now)
    }

    const DATE: &str = "Tue, 10 Nov 2026 21:52:16 GMT";
    const ORIGINAL_ID: &str = "12e375a9-5150-431e-8323-a3a2456c224e";
    const HOST: Ipv4Addr = Ipv4Addr::new(3, 137, 216, 35);
    const BIND: Ipv4Addr = Ipv4Addr::new(172, 26, 7, 227);
    const WITNESS: Ipv4Addr = Ipv4Addr::new(71, 239, 156, 124);
    const MACHINE: &str = "b64ff6c42b3044098b70ba3cdd7185f5";
    const NEW_NAME: &str = "generated-olmo-recovery";
    const NEW_ARN: &str = "arn:aws:lightsail:us-east-2:005535963664:Instance/abc1375a-5150-431e-8323-a3a2456c22bb";

    fn generated_enrollment() -> Value {
        json!({
            "schema":"olmo-lightsail-report-host/1", "instance_name":NEW_NAME, "instance_arn":NEW_ARN,
            "machine_id_sha256":sagrada_lab::sha256(MACHINE.as_bytes()),
            "activation_id":"a".repeat(64), "generation":"generated-generation"
        })
    }

    #[test]
    fn translated_destination_matches_current_machine_activation_and_provider_original() {
        let raw = serde_json::to_vec(&generated_enrollment()).unwrap();
        let host = EnrolledReportHost::from_manager_record(&raw, &format!("{MACHINE}\n")).unwrap();
        let target = host.for_activation("generated-generation", &"a".repeat(64)).unwrap();
        assert!(host.for_activation("another-generation", &"a".repeat(64)).is_err());
        assert!(host.for_activation("generated-generation", &"b".repeat(64)).is_err());
        let mut sdk = original();
        let verify = |target, sdk: &Value| verify_instance(target, &serde_json::to_vec(sdk).unwrap(), HOST, BIND,
            22, WITNESS, &["71.239.156.124/32".into()], httpdate::parse_http_date(DATE).unwrap());
        assert!(verify(ORIGINAL_INSTANCE, &sdk).is_ok());
        assert!(verify(target, &sdk).is_err());
        sdk["instance"]["arn"] = json!(NEW_ARN);
        assert!(verify(target, &sdk).is_err()); // Correct ARN paired with the old name.
        sdk["instance"]["name"] = json!(NEW_NAME);
        assert!(verify(target, &sdk).is_ok());
        assert!(verify(ORIGINAL_INSTANCE, &sdk).is_err());
        sdk["instance"]["arn"] = json!(INSTANCE_ARN);
        assert!(verify(target, &sdk).is_err());
    }

    #[test]
    fn enrollment_rejects_other_accounts_regions_resource_types_names_and_machine_identities() {
        let check = |record: &Value, machine: &str| {
            EnrolledReportHost::from_manager_record(&serde_json::to_vec(record).unwrap(), machine).is_ok()
        };
        for invalid in [
            NEW_ARN.replace("005535963664", "005535963665"),
            NEW_ARN.replace("us-east-2", "us-east-1"),
            NEW_ARN.replace(":Instance/", ":Disk/"),
            NEW_ARN.replace("abc1375a", "notauuid"),
            NEW_ARN.replace("abc1375a-5150-431e-8323-a3a2456c22bb", "00000000-0000-0000-0000-000000000000"),
        ] {
            let mut record = generated_enrollment();
            record["instance_arn"] = json!(invalid);
            assert!(!check(&record, MACHINE));
        }
        for invalid in ["", "-leading", "trailing-", "bad/name", "missing space"] {
            let mut record = generated_enrollment();
            record["instance_name"] = json!(invalid);
            assert!(!check(&record, MACHINE));
        }
        let original = generated_enrollment();
        assert!(!check(&original, "b64ff6c42b3044098b70ba3cdd7185f6"));
        for invalid in ["0".repeat(32), MACHINE.to_uppercase(), format!(" {MACHINE}"), "uninitialized".into()] {
            let mut record = original.clone();
            record["machine_id_sha256"] = json!(sagrada_lab::sha256(invalid.as_bytes()));
            assert!(!check(&record, &invalid));
        }
    }

    // Relevant fields from the retained 2026-11-10 GetInstance original.
    fn original() -> Value {
        json!({
            "ResponseMetadata": {
                "HTTPStatusCode": 200, "RequestId": ORIGINAL_ID,
                "HTTPHeaders":{"date":DATE,"x-amzn-requestid":ORIGINAL_ID}
            },
            "instance":{
                "arn":INSTANCE_ARN,"resourceType":"Instance","name":"research-lab-alpha-002",
                "location":{"availabilityZone":"us-east-2a","regionName":"us-east-2"},
                "publicIpAddress":"3.137.216.35","privateIpAddress":"172.26.7.227",
                "isStaticIp":false,"state":{"code":16,"name":"running"},
                "networking":{"ports":[{"accessDirection":"inbound","accessFrom":"Custom",
                    "accessType":"public","cidrListAliases":["lightsail-connect"],
                    "cidrs":["71.239.156.124/32"],"fromPort":22,"toPort":22,
                    "ipv6Cidrs":[],"protocol":"tcp"}]}
            }
        })
    }

    fn rule(ranges: &[&str]) -> Value {
        json!({"accessDirection":"inbound","accessType":"public","protocol":"tcp",
               "fromPort":443,"toPort":443,"cidrs":ranges})
    }

    fn check(doc: &Value, port: u16, workers: &[&str]) -> Result<(), LabError> {
        verify(
            &serde_json::to_vec(doc).unwrap(),
            HOST,
            BIND,
            port,
            WITNESS,
            &workers.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            httpdate::parse_http_date(DATE).unwrap(),
        )
    }

    #[test]
    fn original_permits_only_selected_ssh_peer() {
        let doc = original();
        assert!(check(&doc, 22, &["71.239.156.124/32"]).is_ok());
        assert!(check(&doc, 443, &["71.239.156.124/32"]).is_err());
        assert!(check(&doc, 22, &["0.0.0.0/0"]).is_err());
        assert!(check(&doc, 22, &["71.239.156.125/32"]).is_err());
    }

    #[test]
    fn matching_report_addresses_do_not_enroll_a_replacement_instance() {
        // A replacement can reuse a public IP and even the original instance name.
        // Match the AWS response to each proposed endpoint and actual private bind.
        // Only the instance ARN differs between the passing and failing observations.
        let replacement_arn = "arn:aws:lightsail:us-east-2:005535963664:Instance/00000000-0000-4000-8000-000000000003";
        let workers = ["8.8.8.0/24".to_string()];
        let now = httpdate::parse_http_date(DATE).unwrap();
        let new_public = Ipv4Addr::new(18, 222, 1, 2);
        let new_private = Ipv4Addr::new(172, 26, 8, 9);
        for (advertised, bind) in [(HOST, BIND), (HOST, new_private), (new_public, new_private)] {
            let mut doc = original();
            let instance = &mut doc["instance"];
            instance["networking"]["ports"] = json!([rule(&["8.8.8.0/24", "71.239.156.124/32"])]);
            instance["publicIpAddress"] = json!(advertised);
            instance["privateIpAddress"] = json!(bind);
            let verify_document = |doc: &Value| {
                verify(
                    &serde_json::to_vec(doc).unwrap(),
                    advertised,
                    bind,
                    443,
                    WITNESS,
                    &workers,
                    now,
                )
            };
            assert!(verify_document(&doc).is_ok());
            doc["instance"]["arn"] = json!(replacement_arn);
            assert!(
                matches!(verify_document(&doc), Err(LabError::Invalid(message))
                if message == "OLMo Lightsail GetInstance instance identity, state or addresses")
            );
        }
    }

    #[test]
    fn restricted_rules_must_cover_whole_worker_network_and_witness() {
        let mut doc = original();
        let rules = &mut doc["instance"]["networking"]["ports"];
        *rules = json!([
            rule(&["71.239.156.124/32", "8.8.8.0/25"]),
            rule(&["8.8.8.128/25"])
        ]);
        assert!(check(&doc, 443, &["8.8.8.0/24"]).is_ok());
        doc["instance"]["networking"]["ports"][1]["cidrs"] = json!(["8.8.8.192/26"]);
        assert!(check(&doc, 443, &["8.8.8.0/24"]).is_err());
        doc["instance"]["networking"]["ports"][0]["cidrs"] = json!(["8.8.8.0/24"]);
        assert!(check(&doc, 443, &["8.8.8.0/24"]).is_err());
    }

    #[test]
    fn explicit_world_requires_world_coverage_and_concrete_public_witness() {
        let mut doc = original();
        doc["instance"]["networking"]["ports"] = json!([rule(&["0.0.0.0/0"])]);
        assert!(check(&doc, 443, &["0.0.0.0/0"]).is_ok());
        assert!(check(&doc, 443, &[]).is_err());
        assert!(check(&doc, 443, &["127.0.0.0/8"]).is_err());
        assert!(check(&doc, 443, &["8.8.8.1/24"]).is_err());
        assert!(check(&doc, 443, &["192.0.2.0/24"]).is_err());
        assert!(check(&doc, 443, &["224.0.0.0/4"]).is_err());
        for witness in [HOST, BIND, Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED] {
            assert!(verify(
                &serde_json::to_vec(&doc).unwrap(),
                HOST,
                BIND,
                443,
                witness,
                &["0.0.0.0/0".into()],
                httpdate::parse_http_date(DATE).unwrap()
            )
            .is_err());
        }
        doc["instance"]["networking"]["ports"][0]["cidrs"] = json!(["0.0.0.0/1"]);
        assert!(check(&doc, 443, &["0.0.0.0/0"]).is_err());
    }

    #[test]
    fn unrelated_alias_protocol_direction_and_port_do_not_open_ipv4_tcp() {
        for (field, val) in [
            ("protocol", json!("udp")),
            ("accessType", json!("private")),
            ("accessDirection", json!("outbound")),
            ("toPort", json!(442)),
            ("cidrs", json!([])),
            ("cidrs", json!(["::/0"])),
        ] {
            let mut doc = original();
            let mut r = rule(&["0.0.0.0/0"]);
            r[field] = val;
            r["accessFrom"] = json!("Anywhere");
            r["cidrListAliases"] = json!(["lightsail-connect"]);
            doc["instance"]["networking"]["ports"] = json!([r]);
            assert!(check(&doc, 443, &["0.0.0.0/0"]).is_err(), "{field}");
        }
        let mut doc = original();
        let mut all = rule(&["0.0.0.0/0"]);
        all["protocol"] = json!("all");
        all["fromPort"] = json!(-1);
        all["toPort"] = json!(-1);
        doc["instance"]["networking"]["ports"] = json!([all]);
        assert!(check(&doc, 443, &["0.0.0.0/0"]).is_ok());
    }

    #[test]
    fn identity_state_http_metadata_and_response_window_are_required() {
        let doc = original();
        let now = httpdate::parse_http_date(DATE).unwrap();
        let original_bytes = serde_json::to_vec(&doc).unwrap();
        let workers = ["71.239.156.124/32".into()];
        for (age, ok) in [(900, true), (901, false)] {
            assert_eq!(
                verify(
                    &original_bytes,
                    HOST,
                    BIND,
                    22,
                    WITNESS,
                    &workers,
                    now + Duration::from_secs(age)
                )
                .is_ok(),
                ok
            );
        }
        assert!(verify(
            &original_bytes,
            HOST,
            BIND,
            22,
            WITNESS,
            &workers,
            now - Duration::from_secs(1)
        )
        .is_err());
        for (pointer, replacement) in [
            (
                "/ResponseMetadata/HTTPHeaders/x-amzn-requestid",
                json!("other"),
            ),
            ("/ResponseMetadata/HTTPHeaders/date", json!("yesterday")),
            ("/ResponseMetadata/HTTPStatusCode", json!(403)),
            ("/instance/arn", json!("arn:other")),
            ("/instance/name", json!("other")),
            ("/instance/location/regionName", json!("us-east-1")),
            ("/instance/publicIpAddress", json!("8.8.8.8")),
            ("/instance/privateIpAddress", json!("172.26.7.228")),
            ("/instance/state/code", json!(80)),
            ("/instance/state/name", json!("stopped")),
        ] {
            let mut value = doc.clone();
            *value.pointer_mut(pointer).unwrap() = replacement;
            assert!(
                check(&value, 22, &["71.239.156.124/32"]).is_err(),
                "{pointer}"
            );
        }
        let raw = String::from_utf8(original_bytes).unwrap().replace(
            "\"HTTPStatusCode\":200",
            "\"HTTPStatusCode\":403,\"HTTPStatusCode\":200",
        );
        assert!(verify(raw.as_bytes(), HOST, BIND, 22, WITNESS, &workers, now).is_err());
    }
}
