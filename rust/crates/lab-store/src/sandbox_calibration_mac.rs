//! Terminal observations made by a named operator using a read-only Modal client.
//! The manager enrolls the file obtained from the collector. The provenance is
//! distinct from both the original create sender and the early Ohio task witness.
use super::*;
use crate::sandbox::{calibration_readback, calibration_result, calibration_staging};
use lab_core::calibration_admission::Ticket;

pub(in crate::sandbox) const JOURNAL: &str = "catechism-calibration-named-operator-terminal/1";

pub(in crate::sandbox) const TIMEOUT_JOURNAL:&str="catechism-calibration-named-operator-timeout/1";
pub(in crate::sandbox) fn journal_type(schema:&Value)->bool{
    schema==JOURNAL || schema==TIMEOUT_JOURNAL
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MacTerminalSelection {
    pub schema: String,
    pub generation: String,
    pub investigation_id: String,
    pub attempt_id: String,
    pub sandbox_id: String,
    pub task_id: String,
    pub profile: String,
    pub workspace_id: String,
    pub workspace_name: String,
    pub client_reference_sha256: String,
    pub collector_sha256: String,
    pub observation_sha256: String,
    pub packet_sha256: String,
    pub early_journal_sha256: String,
    pub create_original_sha256: String,
    pub consumption_command_id: String,
    pub consumption_sequence: u64,
    pub consumption_head: String,
    /// The administrative authorization for the read, in UTC seconds.
    pub observation_not_before: u64,
    pub observation_not_after: u64,
}

impl MacTerminalSelection {
    fn check(&self) -> Result<(), LabError> {
        need(
            matches!(self.schema.as_str(),JOURNAL|TIMEOUT_JOURNAL)
                && self.sandbox_id.starts_with("sb-")
                && self.task_id.starts_with("ta-")
                && self.consumption_sequence > 0
                && self.observation_not_before > 0
                && self.observation_not_after >= self.observation_not_before,
        )?;
        for id in [
            &self.generation,
            &self.investigation_id,
            &self.attempt_id,
            &self.profile,
            &self.sandbox_id,
            &self.task_id,
            &self.workspace_id,
            &self.consumption_command_id,
        ] {
            lab_core::validate_id(id)?;
        }
        need(!self.workspace_name.is_empty() && self.workspace_name.len() <= 256)?;
        for h in [
            &self.collector_sha256,
            &self.observation_sha256,
            &self.packet_sha256,
            &self.early_journal_sha256,
            &self.create_original_sha256,
            &self.consumption_head,
            &self.client_reference_sha256,
        ] {
            lab_core::validate_digest(h)?;
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Report {
    schema: String,
    origin: String,
    profile: String,
    client_reference_sha256: String,
    workspace_id: String,
    workspace_name: String,
    packet_sha256: String,
    packet: Value,
    create_original_sha256: String,
    consumption_command_id: String,
    consumption_head: String,
    consumption_sequence: u64,
    observed_unix_seconds: u64,
    sandbox_id: String,
    task_id: String,
    state: String,
    account: Value,
    task: Value,
    wait: Value,
    stdout: Value,
    collector_sha256: String,
    early_journal_sha256: String,
}

fn report(selected: &MacTerminalSelection, bytes: &[u8]) -> Result<Report, LabError> {
    selected.check()?;
    need(pin(bytes) == selected.observation_sha256)?;
    let r: Report = serde_json::from_value(collect::wire(bytes, MAX_REPLY)?).map_err(storage)?;
    need(
        r.schema == "catechism-calibration-operator-observation/1"
            && r.origin == "named_mac_operator"
            && r.profile == selected.profile
            && r.workspace_id == selected.workspace_id
            && r.workspace_name == selected.workspace_name
            && r.collector_sha256 == selected.collector_sha256
            && r.client_reference_sha256 == selected.client_reference_sha256
            && r.packet_sha256 == selected.packet_sha256
            && r.packet_sha256 == pin(&serde_json::to_vec(&r.packet).map_err(storage)?)
            && r.early_journal_sha256 == selected.early_journal_sha256
            && r.create_original_sha256 == selected.create_original_sha256
            && r.consumption_command_id == selected.consumption_command_id
            && r.consumption_sequence == selected.consumption_sequence
            && r.consumption_head == selected.consumption_head
            && r.sandbox_id == selected.sandbox_id
            && r.task_id == selected.task_id
            && (selected.observation_not_before..=selected.observation_not_after)
                .contains(&r.observed_unix_seconds)
            && matches!(
                r.state.as_str(),
                "stdout_observed" | "terminal_unsuccessful"
            ),
    )?;
    collect::account(&r.account, &selected.workspace_id, &selected.workspace_name)?;
    let response = collect::raw(&r.account["response"], 256 * 1024)?;
    let (token, _, _) = stdout::token_identity(&response)?;
    let reference = json!({"schema_version":1,"profile":"rust_modal_selected_client_v1",
        "endpoint":"https://api.modal.com","client_type":"CLIENT_TYPE_CLIENT","token_id":token});
    need(
        pin(&serde_json::to_vec(&reference).map_err(storage)?) == selected.client_reference_sha256,
    )?;
    Ok(r)
}

type Logs = (Vec<u8>, Vec<Vec<u8>>);
struct Checked {
    source: Derived,
    ticket: Ticket,
    consumed: Envelope,
    receipt: Receipt,
    logs: Option<Logs>,
    timeout:Option<lab_core::calibration_collection::ProviderTimeout>,
}
fn verify(
    sel: &MacTerminalSelection,
    journal: &[u8],
    report_bytes: &[u8],
    rows: &impl StateReader,
    db: &Connection,
    through: u64,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Checked, LabError> {
    need(
        lab_core::canonical_record_bytes(&serde_json::to_value(sel).map_err(storage)?)? == journal,
    )?;
    let r = report(sel, report_bytes)?;
    let issued = r.packet["server_unix_seconds"]
        .as_u64()
        .ok_or_else(|| invalid("invalid staging packet clock"))?;
    // Packet issue and terminal read can use distinct authorized intervals.
    need(
        issued <= r.observed_unix_seconds
            && r.packet
                == calibration_staging::retained_packet(
                    rows,
                    db,
                    &sel.generation,
                    through,
                    artifacts,
                    private,
                    archives,
                    &sel.investigation_id,
                    &sel.attempt_id,
                    issued,
                )?,
    )?;
    let early = lab_core::sandbox::phase(rows, &sel.attempt_id, "task")?
        .ok_or_else(|| conflict("no committed Ohio task"))?
        .1;
    need(
        early.source_original.sha256 == sel.early_journal_sha256
            && early.observation_id == command_id(&sel.attempt_id, "task")
            && early.consumption_sequence == sel.consumption_sequence
            && early.consumption_command_id == sel.consumption_command_id,
    )?;
    let early_bytes = archives.read(&sel.early_journal_sha256).map_err(storage)?;
    need(
        object(&early_bytes) == early.source_original
            && private.read(&sel.early_journal_sha256).map_err(storage)? == early_bytes,
    )?;
    let j: super::Journal =
        serde_json::from_value(collect::wire(&early_bytes, 65536)?).map_err(storage)?;
    let query_bytes = archives.read(&j.query.sha256).map_err(storage)?;
    let reply_bytes = archives.read(&j.reply.sha256).map_err(storage)?;
    need(j.query == object(&query_bytes) && j.reply == object(&reply_bytes))?;
    let q = collect::wire(&query_bytes, 65536)?;
    let reply = collect::wire(&reply_bytes, MAX_REPLY)?;
    need(q["create_original_sha256"] == sel.create_original_sha256)?;
    let (ticket, consumed, receipt, created) = collect::observed_owner(
        &sel.generation,
        &sel.attempt_id,
        &j.selection_sha256,
        &q,
        &reply,
        db,
        through,
        rows,
        archives,
    )?;
    need(
        receipt.head == sel.consumption_head
            && receipt.sequence == sel.consumption_sequence
            && consumed.command_id == sel.consumption_command_id,
    )?;
    let lower = collect::wire(
        &archives
            .read(value(&created, "sender_selection_sha256")?)
            .map_err(storage)?,
        65536,
    )?;
    need(
        lower["expected_client_reference_sha256"] == sel.client_reference_sha256
            && lower["expected_workspace_id"] == sel.workspace_id
            && lower["expected_workspace_name"] == sel.workspace_name,
    )?;
    let ack = collect::raw(&created["operation"]["response"], 8192)?;
    let mut tail = ack.as_slice();
    stdout::field(&mut tail)?;
    let app = (!tail.is_empty()).then_some(value(&r.packet, "app_id")?);
    let (wait_query, wait, logs,timeout) = terminal_originals(sel, &r, app, &ticket.request_sha256)?;
    let source = Derived {
        stage: "status",
        generation: sel.generation.clone(),
        attempt: sel.attempt_id.clone(),
        command: sel.consumption_command_id.clone(),
        sequence: sel.consumption_sequence,
        sandbox: sel.sandbox_id.clone(),
        task: sel.task_id.clone(),
        journal: object(journal),
        phases: vec![Phase {
            name: "status",
            state: "terminal",
            request: wait_query,
            response: wait,
        }],
    };
    Ok(Checked {
        source,
        ticket,
        consumed,
        receipt,
        logs,timeout,
    })
}

fn terminal_originals(
    sel: &MacTerminalSelection,
    r: &Report,
    app: Option<&str>,
    selection: &str,
) -> Result<(Vec<u8>, Vec<u8>, Option<Logs>,Option<lab_core::calibration_collection::ProviderTimeout>), LabError> {
    let (task_query, task_raw) = collect::unary(&r.task, "SandboxGetTaskId")?;
    let (wait_query, wait) = collect::unary(&r.wait, "SandboxWait")?;
    need(
        task_query == prepare_read("task", &sel.sandbox_id)?
            && wait_query == prepare_read("status", &sel.sandbox_id)?,
    )?;
    if sel.schema==TIMEOUT_JOURNAL {
        need(r.state=="terminal_unsuccessful" && r.stdout==json!({}))?;
        let reason=crate::sandbox::calibration_timeout::wait(&wait,app)?;
        crate::sandbox::calibration_timeout::task(&task_raw,&sel.task_id,reason)?;
        return Ok((wait_query,wait,None,Some(reason)));
    }
    let logs=if r.state == "stdout_observed" {
        need(stdout::terminal_task(&task_raw)? == sel.task_id)?;
        stdout::successful_olmo_wait(&wait, app)?;
        let logs = collect::ordered_logs(&r.stdout)?;
        let id = SandboxIdentityV1 {
            sandbox_id: sel.sandbox_id.clone(),
            task_id: sel.task_id.clone(),
        };
        calibration_result::decode(&id, selection, &logs.0, &logs.1)?;
        Some(logs)
    } else {
        need(r.stdout == json!({}))?;
        collect::failed_task_identity(&task_raw, &sel.task_id)?;
        calibration_readback::explicit_failed_exit(&wait, app)?;
        None
    };
    Ok((wait_query, wait, logs,None))
}
/// Loaded only from two pinned manager-owned inputs by the private collection-only opener.
#[derive(Clone)]
pub struct NamedMacTerminal {
    selection: MacTerminalSelection,
    journal: Vec<u8>,
    observation: Vec<u8>,
}
impl NamedMacTerminal {
    pub fn from_manager_files(
        selection: MacTerminalSelection,
        observation: Vec<u8>,
    ) -> Result<Self, LabError> {
        report(&selection, &observation)?;
        let journal =
            lab_core::canonical_record_bytes(&serde_json::to_value(&selection).map_err(storage)?)?;
        Ok(Self {
            selection,
            journal,
            observation,
        })
    }
    pub fn attempt_id(&self) -> &str {
        &self.selection.attempt_id
    }
    pub fn investigation_id(&self) -> &str {
        &self.selection.investigation_id
    }
}
impl Store {
    /// Holds physical ownership and status derivation separate from financial settlement.
    pub fn import_calibration_terminal(
        &mut self,
        selected: &NamedMacTerminal,
    ) -> Result<Receipt, LabError> {
        let s = &selected.selection;
        let scope = self
            .calibration_scope()
            .ok_or_else(|| conflict("missing selected calibration"))?;
        let tip = self.info()?;
        need(
            scope.attempt_id() == s.attempt_id
                && scope.investigation_id() == s.investigation_id
                && tip.generation == s.generation,
        )?;
        let id = command_id(&s.attempt_id, "status");
        if let Some(done) = self.receipt(&id)? {
            need(done.outcome["source_sha256"] == pin(&selected.journal))?;
            return Ok(done);
        }
        let rows = SqlReader(&self.connection);
        let checked = verify(
            s,
            &selected.journal,
            &selected.observation,
            &rows,
            &self.connection,
            tip.sequence,
            &self.artifacts,
            &self.private_artifacts,
            &self.private_archives,
        )?;
        let source = checked.source;
        let command = source.envelope(&rows)?;
        self.private_archives
            .put(&selected.observation)
            .map_err(storage)?;
        self.private_archives
            .put(&selected.journal)
            .map_err(storage)?;
        self.private_artifacts
            .put(&selected.journal)
            .map_err(storage)?;
        for ph in &source.phases {
            self.private_artifacts.put(&ph.request).map_err(storage)?;
            self.private_artifacts.put(&ph.response).map_err(storage)?;
        }
        self.commit_calibration_phases(&command, source)
    }
}
fn archived(
    journal: &[u8],
    rows: &impl StateReader,
    db: &Connection,
    through: u64,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<(MacTerminalSelection, Checked), LabError> {
    let s: MacTerminalSelection =
        serde_json::from_value(collect::wire(journal, 65536)?).map_err(storage)?;
    need(private.read(&pin(journal)).map_err(storage)? == journal)?;
    let bytes = archives.read(&s.observation_sha256).map_err(storage)?;
    let checked = verify(
        &s, journal, &bytes, rows, db, through, artifacts, private, archives,
    )?;
    Ok((s, checked))
}
pub(super) fn replay_phase(
    journal: &[u8],
    rows: &impl StateReader,
    db: &Connection,
    through: u64,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<Derived, LabError> {
    Ok(
        archived(journal, rows, db, through, artifacts, private, archives)?
            .1
            .source,
    )
}
pub(in crate::sandbox) fn recover_collection(
    journal: &[u8],
    rows: &impl StateReader,
    db: &Connection,
    through: u64,
    artifacts: &ArtifactStore,
    private: &ArtifactStore,
    archives: &ArchiveStore,
) -> Result<collect::Recovered, LabError> {
    let (s, c) = archived(journal, rows, db, through, artifacts, private, archives)?;
    let status = lab_core::sandbox::phase(rows, &s.attempt_id, "status")?
        .ok_or_else(|| conflict("no named operator terminal phase"))?
        .1;
    need(
        status.source_original == object(journal)
            && status.observation_id == command_id(&s.attempt_id, "status")
            && status.consumption_command_id == s.consumption_command_id
            && status.consumption_sequence == s.consumption_sequence,
    )?;
    let (result, proof, exit_code) = calibration_readback::derive_owned_terminal(
        rows,
        artifacts,
        private,
        &s.generation,
        &c.ticket,
        &c.receipt,
        &s.attempt_id,
        c.logs.as_ref().map(|(q, f)| (q.as_slice(), f.as_slice())),
        c.timeout,
    )?;
    let mut p = lab_core::decode_record_json(&proof)?;
    if let Some(exit_code)=exit_code.exit_code() {p["schema"] = json!(if exit_code == 0 {
        "catechism-calibration-transport-proof/3"
    } else {
        "catechism-calibration-terminal-failure/3"
    });}
    p["terminal_custody"] = json!({"origin":"named_mac_operator","collector_sha256":s.collector_sha256,
        "observation_sha256":s.observation_sha256,"early_journal_sha256":s.early_journal_sha256,"terminal_journal_sha256":pin(journal)});
    Ok(collect::Recovered {
        ticket: c.ticket,
        consumed: c.consumed,
        receipt: c.receipt,
        result,
        exit_code,
        proof: lab_core::canonical_artifact_record_bytes_v1(&p)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // Generated by the frozen collector against an in-memory raw protobuf service.
    const SUCCESS: &[u8] =
        include_bytes!("../tests/fixtures/catechism/named-operator-success.json");
    const FAILED: &[u8] = include_bytes!("../tests/fixtures/catechism/named-operator-failed.json");

    fn selection(bytes: &[u8]) -> MacTerminalSelection {
        let r: Report = serde_json::from_slice(bytes).unwrap();
        MacTerminalSelection {
            schema: JOURNAL.into(),
            generation: r.packet["generation"].as_str().unwrap().into(),
            investigation_id: r.packet["investigation_id"].as_str().unwrap().into(),
            attempt_id: r.packet["attempt_id"].as_str().unwrap().into(),
            sandbox_id: r.sandbox_id,
            task_id: r.task_id,
            profile: r.profile,
            workspace_id: r.workspace_id,
            workspace_name: r.workspace_name,
            client_reference_sha256: r.client_reference_sha256,
            collector_sha256: r.collector_sha256,
            observation_sha256: pin(bytes),
            packet_sha256: r.packet_sha256,
            early_journal_sha256: r.early_journal_sha256,
            create_original_sha256: r.create_original_sha256,
            consumption_command_id: r.consumption_command_id,
            consumption_sequence: r.consumption_sequence,
            consumption_head: r.consumption_head,
            observation_not_before: r.observed_unix_seconds - 5,
            observation_not_after: r.observed_unix_seconds + 5,
        }
    }
    #[test]
    fn accepts_exact_eof_and_nonzero_from_named_collector() {
        for (raw, pass) in [(SUCCESS, true), (FAILED, false)] {
            let selected = selection(raw);
            let r = report(&selected, raw).unwrap();
            let (_, wait, logs, _) = terminal_originals(
                &selected,
                &r,
                Some(value(&r.packet, "app_id").unwrap()),
                value(&r.packet, "request_sha256").unwrap(),
            )
            .unwrap();
            assert_eq!(logs.is_some(), pass);
            if !pass {
                assert_eq!(
                    calibration_readback::explicit_failed_exit(
                        &wait,
                        Some(value(&r.packet, "app_id").unwrap())
                    )
                    .unwrap(),
                    17
                );
            }
        }
    }
    #[test]
    fn rejects_wrong_time_origin_profile_or_cross_account_claims() {
        let selected = selection(SUCCESS);
        let mut expired = selected.clone();
        expired.observation_not_after = expired.observation_not_before;
        assert!(report(&expired, SUCCESS).is_err());
        for (k, v) in [
            ("profile", "other"),
            ("origin", "ohio_peer"),
            ("state", "pending"),
            ("state", "unknown"),
            ("early_journal_sha256", &"a".repeat(64)),
            ("client_reference_sha256", &"b".repeat(64)),
        ] {
            let mut d: Value = serde_json::from_slice(SUCCESS).unwrap();
            d[k] = json!(v);
            let data = serde_json::to_vec(&d).unwrap();
            let mut selected = selected.clone();
            selected.observation_sha256 = pin(&data);
            assert!(report(&selected, &data).is_err());
        }
        let mut d: Value = serde_json::from_slice(SUCCESS).unwrap();
        d["client_reference_sha256"] = json!("c".repeat(64));
        let data = serde_json::to_vec(&d).unwrap();
        let selected = selection(&data);
        assert!(
            report(&selected, &data).is_err(),
            "raw TokenInfo must match even when wrapper and selection agree"
        );
    }
    #[test]
    fn rejects_mismatched_task_or_wait_wire_and_absent_eof() {
        for change in ["task", "wait", "stdout"] {
            let selected = selection(SUCCESS);
            let mut r = report(&selected, SUCCESS).unwrap();
            match change {
                "task" => r.task["response"] = r.wait["response"].clone(),
                "wait" => r.wait["request"] = r.task["request"].clone(),
                "stdout" => r.stdout["eof"] = json!(false),
                _ => unreachable!(),
            }
            assert!(terminal_originals(
                &selected,
                &r,
                Some(value(&r.packet, "app_id").unwrap()),
                value(&r.packet, "request_sha256").unwrap()
            )
            .is_err());
        }
    }
    #[test]
    fn typed_timeout_uses_completed_raw_wait_without_synthetic_exit_or_frames() {
        use base64::{engine::general_purpose::STANDARD,Engine};
        fn raw(b:&[u8])->Value {json!({"raw_base64":STANDARD.encode(b),"sha256":pin(b),"size_bytes":b.len()})}
        let mut evidence:Value=serde_json::from_slice(FAILED).unwrap();
        let task_id=evidence["task_id"].as_str().unwrap().as_bytes();
        let mut request=vec![10,task_id.len() as u8];
        request.extend_from_slice(task_id);
        evidence["task"]["response"]=raw(&request);
        evidence["wait"]["response"]=raw(&[10,2,8,4]);
        let bytes=serde_json::to_vec(&evidence).unwrap();
        let mut sel=selection(&bytes);
        let r=report(&sel,&bytes).unwrap();
        let parse=|s:&MacTerminalSelection,r:&Report|terminal_originals(s,r,Some(value(&r.packet,"app_id").unwrap()),value(&r.packet,"request_sha256").unwrap());
        assert!(parse(&sel,&r).is_err(),"earlier explicit-exit enrollment cannot accept provider timeout");
        sel.schema=TIMEOUT_JOURNAL.into();
        let (_,_,logs,timeout)=parse(&sel,&r).unwrap();
        assert!(logs.is_none());assert_eq!(timeout,Some(lab_core::calibration_collection::ProviderTimeout::SandboxTimeout));
        for byte in [&[][..],&[10,0],&[10,2,8,0],&[10,2,8,3],&[10,4,8,4,24,124]]{
            let mut d=evidence.clone();d["wait"]["response"]=raw(byte);
            let changed:Report=serde_json::from_value(d).unwrap();assert!(parse(&sel,&changed).is_err());
        }
        let mut d=evidence.clone();d["wait"]["stream_complete"]=json!(false);
        assert!(parse(&sel,&serde_json::from_value(d).unwrap()).is_err());
        let mut d=evidence;d["stdout"]=json!({"eof":true});
        assert!(parse(&sel,&serde_json::from_value(d).unwrap()).is_err());
    }

}
