// Preserve the original JSON tokens in each disclosed report. In particular, a
// Python model's floating-point spelling need not survive Rust serialization.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointExportReports {
    writer: Box<serde_json::value::RawValue>,
    read_update2: Box<serde_json::value::RawValue>,
    read_update3: Box<serde_json::value::RawValue>,
}

#[derive(serde::Deserialize)]
struct CheckpointExportSource {
    execution_id: String,
    attempt_id: String,
    start_sequence: u64,
    terminal_sequence: u64,
    sandbox_id: String,
    task_id: String,
    readback_command_id: String,
    readback_receipt_head: String,
    result_sha256: String,
    result_bytes: u64,
    attempt_financially_settled: bool,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointExportSources {
    parent: CheckpointExportSource,
    writer: CheckpointExportSource,
    read_update2: CheckpointExportSource,
    read_update3: CheckpointExportSource,
}

#[derive(serde::Deserialize)]
struct CheckpointExportProof {
    schema: String,
    campaign_sha256: String,
    activation_id: String,
    generation: String,
    head: String,
    sequence: u64,
    sources: CheckpointExportSources,
    four_role_accounting: CheckpointExportAccounting,
}

#[derive(serde::Deserialize)]
struct CheckpointExportAccounting {
    unsettled_roles: Vec<String>,
}

// A numerical readback writes the owning execution's ledger. Look up its last
// write through the selected source head, even when the current tip has moved on.
fn checkpoint_settled_at(
    db: &Connection, execution: &str, attempt: &str, readback_at: u64, export_at: u64,
) -> Result<bool, LabError> {
    #[derive(serde::Deserialize)]
    struct Attempt { id: String, settled: bool }
    #[derive(serde::Deserialize)]
    struct Ledger { id: String, attempts: Vec<Attempt> }
    let ledger: String = db.query_row(
        "SELECT json_extract(w.value, '$.data.ledger')
         FROM events e JOIN json_each(e.event_json, '$.writes') AS w
         WHERE e.sequence BETWEEN ?1 AND ?2 AND json_extract(w.value, '$.key') = ?3
         ORDER BY e.sequence DESC LIMIT 1",
        rusqlite::params![integer(readback_at)?, integer(export_at)?, format!("execution:{execution}")],
        |row| row.get(0),
    ).map_err(storage)?;
    let ledger: Ledger = serde_json::from_str(&ledger).map_err(storage)?;
    let mut attempts = ledger.attempts.iter().filter(|a| a.id == attempt);
    let selected = attempts.next().ok_or_else(|| storage("missing checkpoint attempt accounting at source head"))?;
    require(ledger.id == execution && attempts.next().is_none(), "ambiguous checkpoint attempt accounting")?;
    Ok(selected.settled)
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointExport {
    schema: String,
    proof: CheckpointExportProof,
    results: CheckpointExportReports,
}

pub(crate) fn verify_checkpoint_export(
    db: &Connection, episode: &crate::post_campaign_episode::PostCampaignEpisode, raw: &[u8],
) -> Result<(), LabError> {
    let window = gpu_window::current(&SqlReader(db))?.ok_or_else(|| storage("missing GPU window for checkpoint export"))?;
    require(window.command(true)? == episode.close_command_id, "checkpoint export belongs to a different GPU window")?;
    verify_enrolled_checkpoint_export(db, episode, raw, &record_hash(&serde_json::to_value(&window.campaign).map_err(storage)?)?, &window.source_activation)
}

fn verify_enrolled_checkpoint_export(
    db: &Connection, episode: &crate::post_campaign_episode::PostCampaignEpisode, raw: &[u8], campaign: &str, activation: &str,
) -> Result<(), LabError> {
    require(raw.len() <= 4 * 1024 * 1024 && raw.len() as u64 == episode.export_bytes && hash(raw) == episode.export_sha256,
        "checkpoint export differs from the selected bytes")?;
    let packet: CheckpointExport = serde_json::from_slice(raw).map_err(|_| storage("invalid checkpoint export format"))?;
    let proof = packet.proof;
    require(packet.schema == "olmo-checkpoint-operator-evidence/1" && proof.schema == "olmo-retained-checkpoint-pair/1"
        && proof.campaign_sha256 == campaign && proof.activation_id == activation && proof.generation == episode.closed.generation
        && proof.sequence == episode.export_source_sequence && proof.head == episode.export_source_head,
        "checkpoint export has a different scientific source")?;
    let reports = packet.results;
    let sources = proof.sources;
    let mut unsettled = std::collections::BTreeSet::new();
    for (role, source, report) in [
        (Role::Parent, sources.parent, None),
        (Role::Writer, sources.writer, Some(reports.writer)),
        (Role::ReadUpdate2, sources.read_update2, Some(reports.read_update2)),
        (Role::ReadUpdate3, sources.read_update3, Some(reports.read_update3)),
    ] {
        let key = format!("olmo_stage_readback:{}", olmo::stage_id(campaign, role));
        let row = read_entity(db, &key)?.ok_or_else(|| storage("missing checkpoint export readback"))?;
        let rb: olmo::Readback = serde_json::from_value(row.data).map_err(storage)?;
        let command = format!("olmo-readback-{}", hash(rb.stage.consumption_command_id.as_bytes()));
        let receipt = read_receipt(db, &command)?.ok_or_else(|| storage("missing checkpoint export receipt"))?;
        require(row.version == 1 && rb.stage.role == role && rb.stage.campaign_sha256 == campaign && rb.stage.activation_id == activation
            && source.execution_id == rb.stage.execution_id && source.attempt_id == rb.stage.attempt_id
            && source.start_sequence == rb.consumption_sequence && source.sandbox_id == rb.sandbox_id && source.task_id == rb.task_id
            && source.terminal_sequence == receipt.sequence && receipt.sequence <= proof.sequence && source.readback_command_id == command
            && source.readback_receipt_head == receipt.head && receipt.outcome["result_sha256"] == rb.result.sha256
            && source.result_sha256 == rb.result.sha256 && source.result_bytes == rb.result.size_bytes,
            "checkpoint source differs from its original GPU readback")?;
        let settled = checkpoint_settled_at(db, &source.execution_id, &source.attempt_id, receipt.sequence, proof.sequence)?;
        require(source.attempt_financially_settled == settled, "checkpoint attempt accounting differs at source head")?;
        if !settled { unsettled.insert(role.label()); }
        if let Some(report) = report {
            let bytes = report.get().as_bytes();
            require(bytes.len() as u64 == rb.result.size_bytes && hash(bytes) == rb.result.sha256,
                "checkpoint report differs from its original result bytes")?;
        }
    }
    let reported = &proof.four_role_accounting.unsettled_roles;
    require(reported.len() == unsettled.len() && reported.iter().map(String::as_str).collect::<std::collections::BTreeSet<_>>() == unsettled,
        "checkpoint unsettled roles differ at source head")?;
    Ok(())
}
