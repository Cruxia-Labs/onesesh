//! Fixed operator-reported Modal v2 sandbox and volume originals for the two root setup actions.
use super::*;

#[path = "olmo_mount_layout_wire.rs"]
mod diagnostic;
pub use diagnostic::verify_diagnostic;
#[path = "olmo_marker_metadata_wire.rs"]
mod marker_metadata;
pub use marker_metadata::{verify_marker_metadata, MarkerMetadataBinding};
#[path="olmo_corrected_workspace_wire.rs"]
mod workspace;
pub use workspace::{verify_workspace,verify_public_workspace};
#[path = "olmo_protected_workspace_wire.rs"]
mod protected_workspace;
pub use protected_workspace::verify_protected_workspace;

const GUEST: &str = "a3a269e34425d03ba8e9c1298ee1cef6997e0cb960c17500aea18b8533ac6b79";
const CLOSE: &str = "c59e28d09eeec0a9eed6b04f04e83cffe6c2350372f9066be06a1143494724ae";
const APP: &str = "ap-pcH2icmrbpDyehSFPv7l41";
const IMAGE: &str = "im-zeAJkAAdoEOMkx3M56Pc0j";
const ASSETS: &str = "vo-rUknypf0Im1OWVqfFfZY5w";
const SCRATCH: &str = "vo-h14q72ZmJsrI6Hop2AX2jJ";
const PUBLICATION: &str = "vo-mbOLbUsq6xZI8Z17leEi8p";
const PREPARE: &str = "olmo-setup-root-prepare-01";
const VERIFY: &str = "olmo-setup-root-verify-01";

fn challenge() -> Result<String, LabError> {
    hash(&json!([
        "olmo-root-recovery-challenge/1",
        CLOSE,
        PREPARE,
        VERIFY,
        SCRATCH,
        PUBLICATION,
        GUEST
    ]))
}

pub fn operation(step: Step, ctx: &Context) -> Result<Value, LabError> {
    check(
        matches!(step, Step::Prepare | Step::Verify)
            && ctx.app_id == APP
            && ctx.image_id == IMAGE
            && json!(ctx.volume_ids)
                == json!({"assets":ASSETS, "scratch":SCRATCH, "publication":PUBLICATION}),
    )?;
    let challenge = challenge()?;
    Ok(
        json!({"schema":"olmo-root-recovery-operation/1", "method":"SandboxCreate", "action":step.label(),
        "name":format!("olmo-root2-{}-{}", step.label(), &challenge[..32]), "challenge":challenge,
        "guest_sha256":GUEST, "cpu_milli":125, "memory_mib":256, "timeout_seconds":120, "gpu_count":0,
        "runtime":"gvisor", "network":"blocked", "worker_uid":if step == Step::Prepare {0} else {10001},
        "mounts":{"scratch":"/scratch/olmo","publication":"/published/olmo"},
        "volume_ids":{"scratch":SCRATCH,"publication":PUBLICATION}, "max_list_entries":2}),
    )
}

fn bad() -> LabError {
    invalid("Invalid OLMo mount recovery original")
}

#[derive(Clone, Copy)]
enum Field<'a> {
    Int(u64),
    Bytes(&'a [u8]),
    Fixed,
}

struct Packet<'a>(Vec<(u64, Field<'a>)>);
impl<'a> Packet<'a> {
    fn parse(mut input: &'a [u8]) -> Result<Self, LabError> {
        fn take<'b>(src: &mut &'b [u8], n: usize) -> Result<&'b [u8], LabError> {
            let (s, rest) = src.split_at_checked(n).ok_or_else(bad)?;
            *src = rest;
            Ok(s)
        }
        fn varint(src: &mut &[u8]) -> Result<u64, LabError> {
            let mut n = 0;
            for shift in (0..=63).step_by(7) {
                let byte = take(src, 1)?[0];
                check(shift < 63 || byte < 2)?;
                n |= u64::from(byte & 127) << shift;
                if byte < 128 {
                    return Ok(n);
                }
            }
            Err(bad())
        }
        let mut fields = Vec::new();
        while !input.is_empty() {
            let tag = varint(&mut input)?;
            let key = tag >> 3;
            check((1..(1 << 29)).contains(&key) && fields.len() < 2048)?;
            let value = match tag & 7 {
                0 => Field::Int(varint(&mut input)?),
                1 => {
                    take(&mut input, 8)?;
                    Field::Fixed
                }
                2 => {
                    let n = usize::try_from(varint(&mut input)?).map_err(|_| bad())?;
                    Field::Bytes(take(&mut input, n)?)
                }
                5 => {
                    take(&mut input, 4)?;
                    Field::Fixed
                }
                _ => return Err(bad()),
            };
            fields.push((key, value));
        }
        Ok(Self(fields))
    }
    fn one(&self, key: u64) -> Result<Option<Field<'a>>, LabError> {
        let mut found = self.0.iter().filter(|(k, _)| *k == key);
        let value = found.next().map(|(_, v)| *v);
        check(found.next().is_none())?;
        Ok(value)
    }
    fn bytes(&self, key: u64) -> Result<&'a [u8], LabError> {
        match self.one(key)? {
            None => Ok(&[]),
            Some(Field::Bytes(v)) => Ok(v),
            _ => Err(bad()),
        }
    }
    fn int(&self, key: u64) -> Result<u64, LabError> {
        match self.one(key)? {
            None => Ok(0),
            Some(Field::Int(v)) => Ok(v),
            _ => Err(bad()),
        }
    }
    fn repeated(&self, key: u64) -> Result<Vec<&'a [u8]>, LabError> {
        self.0
            .iter()
            .filter(|(k, _)| *k == key)
            .map(|(_, v)| match v {
                Field::Bytes(raw) => Ok(*raw),
                _ => Err(bad()),
            })
            .collect()
    }
}

fn unhex(value: &Value, limit: usize) -> Result<Vec<u8>, LabError> {
    let text = value.as_str().ok_or_else(bad)?;
    check(text.len() <= 2 * limit && text.len() % 2 == 0)?;
    fn nibble(c: u8) -> Result<u8, LabError> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            _ => Err(bad()),
        }
    }
    text.as_bytes()
        .chunks_exact(2)
        .map(|p| Ok(nibble(p[0])? * 16 + nibble(p[1])?))
        .collect()
}

fn marker(role: &str, volume: &str, c: &str) -> (String, usize) {
    let content = format!("olmo-root-marker/2\n{c}\n{role}\n{volume}\n");
    (
        format!("olmo-root-v2-{}", sha(content.as_bytes())),
        content.len(),
    )
}

fn packets(
    v: &Value,
    hex: &str,
    digests: &str,
    max_count: usize,
    limit: usize,
) -> Result<Vec<Vec<u8>>, LabError> {
    let originals = v[hex].as_array().ok_or_else(bad)?;
    let hashes = v[digests].as_array().ok_or_else(bad)?;
    check(originals.len() <= max_count && hashes.len() == originals.len())?;
    originals
        .iter()
        .zip(hashes)
        .map(|(wire, digest)| {
            let raw = unhex(wire, limit)?;
            check(*digest == sha(&raw))?;
            Ok(raw)
        })
        .collect()
}

fn listings(pair: &Value, marked: bool, c: &str) -> Result<(), LabError> {
    keys(pair, &["scratch", "publication"])?;
    for (role, volume) in [("scratch", SCRATCH), ("publication", PUBLICATION)] {
        let row = &pair[role];
        keys(
            row,
            &[
                "method",
                "volume_id",
                "request_sha256",
                "response_sha256s",
                "response_hex",
                "entries",
                "stream_complete",
            ],
        )?;
        let mut req = list_request(volume);
        number(&mut req, 3, 2);
        check(
            row["method"] == "VolumeListFiles2"
                && row["volume_id"] == volume
                && row["request_sha256"] == sha(&req)
                && row["stream_complete"] == true,
        )?;
        let mut entries = Vec::new();
        for raw in packets(row, "response_hex", "response_sha256s", 8, 4096)? {
            let frame = Packet::parse(&raw)?;
            check(frame.0.iter().all(|(k, _)| *k == 1))?;
            for item in frame.repeated(1)? {
                let file = Packet::parse(item)?;
                check(file.0.iter().all(|(k, _)| (1..=4).contains(k)))?;
                let path = std::str::from_utf8(file.bytes(1)?).map_err(|_| bad())?;
                file.int(3)?;
                entries.push(json!({"path":path.strip_prefix('/').unwrap_or(path),"type":file.int(2)?,"size_bytes":file.int(4)?}));
                check(entries.len() <= 1)?;
            }
        }
        let (name, n) = marker(role, volume, c);
        let expected = if marked {
            vec![json!({"path":name,"type":1,"size_bytes":n})]
        } else {
            vec![]
        };
        check(entries == expected && row["entries"] == json!(expected))?;
    }
    Ok(())
}

fn create_request(
    step: Step,
    ctx: &Context,
    op: &Value,
    proof: Option<&str>,
    supplied: &[u8],
) -> Result<Vec<u8>, LabError> {
    let top = Packet::parse(supplied)?;
    let def = Packet::parse(top.bytes(2)?)?;
    let args = def.repeated(1)?;
    let pos = if step == Step::Prepare { 4 } else { 9 };
    let guest = args.get(pos).ok_or_else(bad)?;
    check(sha(guest) == GUEST)?;
    let mut d = Vec::new();
    if step == Step::Verify {
        for arg in [
            "/usr/bin/setpriv",
            "--reuid=10001",
            "--regid=10001",
            "--clear-groups",
            "--no-new-privs",
        ] {
            bytes(&mut d, 1, arg.as_bytes());
        }
    }
    for arg in [
        b"/opt/venv/bin/python".as_slice(),
        b"-I",
        b"-B",
        b"-c",
        guest,
        step.label().as_bytes(),
        string(op, "challenge")?.as_bytes(),
    ] {
        bytes(&mut d, 1, arg);
    }
    if let Some(digest) = proof {
        bytes(&mut d, 1, digest.as_bytes());
    }
    bytes(&mut d, 3, ctx.image_id.as_bytes());
    let mut limits = Vec::new();
    for (k, n) in [(2, 256), (3, 125), (5, 256), (7, 125)] {
        number(&mut limits, k, n);
    }
    bytes(&mut d, 5, &limits);
    number(&mut d, 7, 120);
    for (role, path) in ROOTS {
        let mut mount = scalar(1, &ctx.volume_ids[role]);
        bytes(&mut mount, 2, path.as_bytes());
        bytes(&mut d, 13, &mount);
    }
    bytes(&mut d, 22, &[8, 2]);
    bytes(&mut d, 28, b"gvisor");
    bytes(&mut d, 30, string(op, "name")?.as_bytes());
    let mut q = scalar(1, APP);
    bytes(&mut q, 2, &d);
    Ok(q)
}

fn unary(row: &Value, method: &str, req: &[u8]) -> Result<Vec<u8>, LabError> {
    let mut names = vec![
        "method",
        "request_sha256",
        "response_sha256",
        "response_hex",
    ];
    if method == "SandboxCreate" {
        names.push("request_hex");
    }
    if method == "SandboxWait" {
        names.extend(["status", "exitcode"]);
    }
    keys(row, &names)?;
    let response = unhex(&row["response_hex"], 16384)?;
    check(
        row["method"] == method
            && row["request_sha256"] == sha(req)
            && row["response_sha256"] == sha(&response),
    )?;
    Ok(response)
}

fn stdout(row: &Value, sb: &str, ta: &str, expected: &[u8]) -> Result<(), LabError> {
    keys(
        row,
        &[
            "method",
            "request_sha256",
            "frame_sha256s",
            "frame_hex",
            "eof",
            "data_sha256",
        ],
    )?;
    let mut req = scalar(1, sb);
    number(&mut req, 2, 1);
    float(&mut req, 3, 5.0);
    check(
        row["method"] == "SandboxGetLogs"
            && row["eof"] == true
            && row["request_sha256"] == sha(&req)
            && row["data_sha256"] == sha(expected),
    )?;
    let mut out = Vec::new();
    let mut eof = false;
    for raw in packets(row, "frame_hex", "frame_sha256s", 64, 16384)? {
        check(!eof && !raw.is_empty())?;
        let frame = Packet::parse(&raw)?;
        let task = frame.bytes(1)?;
        check(task.is_empty() || task == ta.as_bytes())?;
        for item in frame.repeated(2)? {
            let log = Packet::parse(item)?;
            let data = log.bytes(1)?;
            check(log.int(8)? <= 1 && data.len() <= expected.len() - out.len())?;
            out.extend_from_slice(data);
        }
        let end = frame.int(14)?;
        check(end <= 1)?;
        eof = end == 1;
    }
    check(eof && out == expected)
}

pub fn verify_result(
    step: Step,
    ctx: &Context,
    selection: &Value,
    original: &Value,
) -> Result<(String, String), LabError> {
    let op = operation(step, ctx)?;
    let verify = step == Step::Verify;
    keys(
        original,
        &[
            "schema",
            "selection_sha256",
            "consumption_command_id",
            "consumption_head",
            "workspace_id_sha256",
            "sdk_version",
            "sandbox_id",
            "task_id",
            "cpu",
            "roots",
            "guest_result",
        ],
    )?;
    check(
        canonical_record_bytes(original)?.len() <= 65536
            && selection["operation"] == op
            && selection["step"] == step.label()
            && original["schema"] == "olmo-root-recovery-result/1"
            && original["selection_sha256"] == hash(selection)?
            && original["workspace_id_sha256"] == WORKSPACE_SHA
            && original["sdk_version"] == "1.4.2"
            && original["consumption_command_id"] == if verify { VERIFY } else { PREPARE },
    )?;
    digest(original, "consumption_head")?;
    let sb = string(original, "sandbox_id")?;
    let ta = string(original, "task_id")?;
    check(id(sb, "sb-") && id(ta, "ta-"))?;
    let roots = &original["roots"];
    keys(roots, &["before", "after"])?;
    let c = string(&op, "challenge")?;
    listings(&roots["before"], verify, c)?;
    listings(&roots["after"], !verify, c)?;
    let proof = if verify {
        Some(hash(&roots["before"])?)
    } else {
        None
    };
    let cpu = &original["cpu"];
    keys(cpu, &["create", "task", "wait", "stdout"])?;
    let req = unhex(&cpu["create"]["request_hex"], 65536)?;
    check(req == create_request(step, ctx, &op, proof.as_deref(), &req)?)?;
    check(unary(&cpu["create"], "SandboxCreate", &req)? == scalar(1, sb))?;
    let mut task_req = scalar(1, sb);
    float(&mut task_req, 2, 120.0);
    number(&mut task_req, 3, 1);
    let raw = unary(&cpu["task"], "SandboxGetTaskId", &task_req)?;
    let task = Packet::parse(&raw)?;
    check(task.0.iter().all(|(k, _)| matches!(k, 1 | 2)) && task.bytes(1)? == ta.as_bytes())?;
    let task_result = Packet::parse(task.bytes(2)?)?;
    check(task_result.int(1)? <= 1 && task_result.int(3)? == 0)?;
    let mut wait_req = scalar(1, sb);
    float(&mut wait_req, 2, 120.0);
    let raw = unary(&cpu["wait"], "SandboxWait", &wait_req)?;
    let wait = Packet::parse(&raw)?;
    let result = Packet::parse(wait.bytes(1)?)?;
    check(
        result.int(1)? == 1
            && result.int(3)? == 0
            && cpu["wait"]["status"] == 1
            && cpu["wait"]["exitcode"] == 0,
    )?;
    let mut checked = serde_json::Map::new();
    for (r, p) in ROOTS {
        let volume = &ctx.volume_ids[r];
        let (name, _) = marker(r, volume, c);
        checked.insert(
            r.into(),
            json!({"volume_id":volume,"path":p,"marker":name,"entries":if verify {0}else{1},
            "uid":10001,"gid":10001,"mode":448}),
        );
    }
    let guest = json!({"schema":"olmo-root-recovery-guest/2","action":step.label(),"challenge":c,
        "marker_listing_sha256":proof,"roots":checked,"worker_workspace_verified":verify});
    check(original["guest_result"] == guest)?;
    let mut expected = canonical_record_bytes(&guest)?;
    expected.push(b'\n');
    stdout(&cpu["stdout"], sb, ta, &expected)?;
    Ok((sb.to_owned(), ta.to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::olmo_setup::root_recovery as recovery;

    fn ctx() -> Context {
        serde_json::from_value(json!({"app_id":APP,"image_id":IMAGE,"volume_ids":{
            "scratch":SCRATCH,"publication":PUBLICATION,"assets":ASSETS}}))
        .unwrap()
    }

    fn case(step: Step) -> (Value, Value) {
        let ctx = ctx();
        let sel = json!({"schema":"olmo-root-recovery-selection/1","step":step,"context":ctx,"environment":"main",
            "workspace_name":crate::operator_identity::FIXTURE_PROFILE,"workspace_id_sha256":WORKSPACE_SHA,"sdk_version":"1.4.2",
            "image_manifest_sha256":crate::olmo::WORKER_IMAGE,"original_prepare_consumption_command_id":recovery::OLD_PREPARE,
            "original_prepare_failure_sha256":recovery::FAILURE,"operator_source_sha256":recovery::PROVIDER_SHA,
            "operation":operation(step,&ctx).unwrap()});
        let raw = match step {
            Step::Prepare => {
                include_str!("../tests/fixtures/olmo_root_recovery_prepare_sdk_v1.json")
            }
            Step::Verify => include_str!("../tests/fixtures/olmo_root_recovery_verify_sdk_v1.json"),
            _ => unreachable!(),
        };
        (sel, serde_json::from_str(raw).unwrap())
    }

    #[test]
    fn both_sdk_originals_match_selected_workload_and_exact_commands() {
        for step in [Step::Prepare, Step::Verify] {
            let (sel, r) = case(step);
            let (sb, ta) = verify_result(step, &ctx(), &sel, &r).unwrap();
            assert_eq!(sb, r["sandbox_id"]);
            assert_eq!(ta, r["task_id"]);
            let mut other = ctx();
            other
                .volume_ids
                .insert("scratch".into(), PUBLICATION.into());
            assert!(operation(step, &other).is_err());
        }
    }

    #[test]
    fn volume_mapping_cannot_swap_across_both_sandboxes() {
        let (sel, mut r) = case(Step::Verify);
        let original = r["roots"]["before"].clone();
        for (a, b) in [("scratch", "publication"), ("publication", "scratch")] {
            for k in ["response_hex", "response_sha256s", "entries"] {
                r["roots"]["before"][a][k] = original[b][k].clone();
            }
        }
        assert!(verify_result(Step::Verify, &ctx(), &sel, &r).is_err());
    }

    #[test]
    fn rejects_foreign_selection_request_response_and_stdout() {
        let (sel, r) = case(Step::Prepare);
        for (path, value) in [
            ("/selection_sha256", json!("0".repeat(64))),
            ("/sandbox_id", json!("sb-foreign")),
            ("/task_id", json!("ta-foreign")),
            ("/cpu/create/request_hex", json!("0a00")),
            ("/roots/before/scratch/stream_complete", json!(false)),
            ("/guest_result/challenge", json!("0".repeat(64))),
            ("/cpu/stdout/eof", json!(false)),
        ] {
            let mut wrong = r.clone();
            *wrong.pointer_mut(path).unwrap() = value;
            assert!(
                verify_result(Step::Prepare, &ctx(), &sel, &wrong).is_err(),
                "{path}"
            );
        }
        let mut wrong = r.clone();
        let refused = b"\x0a\x02\x08\x02";
        wrong["cpu"]["wait"]["response_hex"] = json!("0a020802");
        wrong["cpu"]["wait"]["response_sha256"] = json!(sha(refused));
        assert!(verify_result(Step::Prepare, &ctx(), &sel, &wrong).is_err());
        let mut missing_end = r.clone();
        let frames = missing_end["cpu"]["stdout"]["frame_hex"]
            .as_array_mut()
            .unwrap();
        let last = frames.len() - 1;
        frames[last] = json!("7000");
        missing_end["cpu"]["stdout"]["frame_sha256s"][last] = json!(sha(&[112, 0]));
        assert!(verify_result(Step::Prepare, &ctx(), &sel, &missing_end).is_err());
    }
}
