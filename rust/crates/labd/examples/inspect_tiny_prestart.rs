//! Read-only assessment of retained host observations. No settlement or execution interface.
use serde::Deserialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fs,
    path::Path,
};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
struct Sender {
    generation: String,
    attempt: String,
    authority_sequence: u64,
    authority_head: String,
    start_sequence: u64,
    start_command: String,
    start_request_hash: String,
    intent_sha256: String,
    boot: String,
    intent_ctime_ns: u64,
    worker_exit_wall_us: u64,
    failed_worker_unit: String,
}
#[derive(Deserialize)]
struct Engine {
    attempt_id: String,
    generation: String,
    boot: String,
    start_request_hash: String,
    intent_sha256: String,
    target_container: String,
    target_events: u64,
    event_count: usize,
    control_attempt_id: String,
    control_lifecycle: Vec<(String, u64)>,
    since_unix_seconds: u64,
    until_unix_seconds: u64,
    engine_start_monotonic_us: u64,
}
#[derive(Deserialize)]
struct Job {
    attempt: String,
    job: String,
    outcome: String,
    ledger: String,
    needs_reconciliation: bool,
    claim_sequence: u64,
    dir_change_time_ns: u64,
}
#[derive(Deserialize)]
struct Pending {
    attempt_id: String,
    status: String,
    collection_id: Option<String>,
    consumption_command_id: String,
}
#[derive(Deserialize)]
struct Inventory {
    generation: String,
    head: String,
    sequence: u64,
    rows: Vec<Job>,
    pending: Pending,
}
#[derive(Deserialize)]
struct Worker {
    attempt: String,
    generation: String,
    head: String,
    sequence: u64,
    boot_id: String,
    failed_unit: String,
    retained_job_count: usize,
    latest_journal_ctime_ns: u64,
    start_command: String,
    service: Service,
    target_job_present: bool,
    target_collection_present: bool,
    slot_present: bool,
}
#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Service {
    #[serde(rename = "InvocationID")]
    invocation_id: String,
    result: String,
    exec_main_status: String,
    exec_main_start_timestamp_monotonic: String,
    exec_main_exit_timestamp_monotonic: String,
}

// Pins for the original release whose pre-container control flow was inspected.
const RELEASE: &str = "630375a869fde074193969afa5da7a1bbf05fc83e084a78a570dde5fbb925b2a";
const TEMPLATE: &str = "/etc/systemd/system/onesesh-tiny-host-policy-v1@.service";

#[derive(Deserialize)]
struct SourceBoundary {
    unit: String,
    invocation: String,
    release: String,
    original_intent_unix_ns: u64,
    files: BTreeMap<String, String>,
    exchange_ast_sha256: String,
}

fn check_source(source: &SourceBoundary, worker: &Worker, sender: &Sender) -> Result<()> {
    let archive = format!("/opt/onesesh-tiny-host-policy-v1/{RELEASE}/supervisor.pyz");
    require(
        source.unit == worker.failed_unit
            && source.invocation == worker.service.invocation_id
            && source.original_intent_unix_ns == sender.intent_ctime_ns
            && source.release == RELEASE
            && source.files.len() == 2
            && source.files.get(&archive).map(String::as_str) == Some(RELEASE)
            && source.files.get(TEMPLATE).map(String::as_str)
                == Some("aa414cb886be142a7242335a5cb2dff98f01c4d18c0423863d4e7077731f7afb")
            && source.exchange_ast_sha256
                == "d470fc414983237c4c2dcbf8bd3ffbf3915678848a81988adbf74781633dba34",
        "worker service invocation, release or execution function differs",
    )
}

fn require(ok: bool, msg: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(msg.into())
    }
}
fn key(generation: &str, attempt: &str) -> Result<String> {
    Ok(sagrada_lab::sha256(&serde_json::to_vec(&[
        generation, attempt,
    ])?))
}
fn inspect(s: &Sender, e: &Engine, w: &Worker, i: &Inventory) -> Result<()> {
    let target = key(&i.generation, &s.attempt)?;
    require(
        s.generation == i.generation
            && w.generation == i.generation
            && e.generation == i.generation
            && s.authority_head == i.head
            && w.head == i.head
            && s.authority_sequence == i.sequence
            && w.sequence == i.sequence
            && s.start_sequence <= i.sequence,
        "authority snapshots differ",
    )?;
    require(
        s.attempt == i.pending.attempt_id
            && s.attempt == e.attempt_id
            && s.attempt == w.attempt
            && w.start_command == s.start_command
            && i.pending.consumption_command_id == s.start_command
            && i.pending.status == "start_consumed"
            && i.pending.collection_id.is_none(),
        "attempt state differs",
    )?;
    require(
        e.boot == s.boot
            && w.boot_id.replace('-', "") == s.boot
            && s.failed_worker_unit == w.failed_unit
            && w.service.result == "exit-code"
            && w.service.exec_main_status == "3"
            && e.engine_start_monotonic_us
                < w.service
                    .exec_main_start_timestamp_monotonic
                    .parse::<u64>()?
            && w.service
                .exec_main_start_timestamp_monotonic
                .parse::<u64>()?
                < w.service
                    .exec_main_exit_timestamp_monotonic
                    .parse::<u64>()?,
        "worker exit or engine lifetime differs",
    )?;
    require(
        s.start_request_hash == e.start_request_hash
            && s.intent_sha256 == e.intent_sha256
            && e.target_container == format!("onesesh-tiny-{target}")
            && e.target_events == 0
            && !w.target_job_present
            && !w.target_collection_present
            && !w.slot_present,
        "contradictory dispatch evidence",
    )?;
    require(
        w.retained_job_count == 16
            && i.rows.len() == 16
            && w.latest_journal_ctime_ns / 1_000_000_000 + 1 < s.intent_ctime_ns / 1_000_000_000,
        "original 16-slot worker was not demonstrably full before dispatch",
    )?;
    let mut names = BTreeSet::new();
    for job in &i.rows {
        require(
            job.attempt != s.attempt
                && names.insert(&job.attempt)
                && job.job == format!("job-{}", key(&i.generation, &job.attempt)?)
                && job.outcome == "completed"
                && job.ledger == "completed"
                && !job.needs_reconciliation
                && job.claim_sequence < s.start_sequence
                && job.dir_change_time_ns <= w.latest_journal_ctime_ns,
            "retained job evidence differs",
        )?;
    }
    require(
        names.contains(&e.control_attempt_id)
            && (5..256).contains(&e.event_count)
            && e.control_lifecycle
                .iter()
                .map(|x| x.0.as_str())
                .eq(["create", "attach", "start", "die", "destroy"]),
        "engine control missing",
    )?;
    let times: Vec<_> = e.control_lifecycle.iter().map(|x| x.1).collect();
    require(
        times.windows(2).all(|t| t[0] < t[1])
            && e.since_unix_seconds <= times[0] / 1_000_000_000
            && times[4] < s.intent_ctime_ns
            && s.intent_ctime_ns / 1000 < s.worker_exit_wall_us
            && s.worker_exit_wall_us / 1_000_000 < e.until_unix_seconds,
        "engine history interval differs",
    )
}
fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<(T, String)> {
    use std::io::{BufReader, Read};
    let mut buf = Vec::new();
    BufReader::new(fs::File::open(p)?)
        .take(65537)
        .read_to_end(&mut buf)?;
    require(buf.len() <= 65536, "oversize observation")?;
    Ok((serde_json::from_slice(&buf)?, sagrada_lab::sha256(&buf)))
}
fn main() -> Result<()> {
    let root = std::env::args_os()
        .nth(1)
        .ok_or("supply retained study directory")?;
    let root = Path::new(&root);
    let repair = root.join("worker-capacity-repair");
    let (s, sender_hash): (Sender, _) = read(&repair.join("sender-witness-identity.json"))?;
    let (worker, worker_hash) = read(&repair.join("original-attempt-witness.json"))?;
    let (source, source_hash) = read(&repair.join("source-boundary-witness.json"))?;
    let (engine, engine_hash) = read(&repair.join("engine-history-receipt.json"))?;
    let (inventory, inventory_hash) = read(&root.join("worker-journal-authority-join-1084.json"))?;
    check_source(&source, &worker, &s)?;
    inspect(&s, &engine, &worker, &inventory)?;
    let observations = BTreeMap::from([
        ("sender", sender_hash),
        ("worker", worker_hash),
        ("release", source_hash),
        ("engine", engine_hash),
        ("authority_inventory", inventory_hash),
    ]);
    println!(
        "{}",
        serde_json::json!({"assessment":"consistent_with_precontainer_refusal","attempt":s.attempt,
        "authority_head":s.authority_head,"observations_sha256":observations,"worker_release":source.release,"worker_invocation":source.invocation,"terminal_outcome_established":false,"canonical_writes":0})
    );
    Ok(())
}
