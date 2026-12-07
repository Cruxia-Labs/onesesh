use super::{absolute, check_service, Checked};
use crate::{
    activation::{
        core, hash, invalid, need, paths, record, target_sha256, FilePin, FreshStartProof,
        TargetEnrollment,
    },
    calibration_source::{self, Originals, StartContext},
    modal_sidecar::{monotonic_ns, Peer, Socket},
    replacement_fence_wire::{self as fence, Challenge, Purpose, Window},
    replacement_storage::cloud_fence,
    retired_source_checker::FileIdentity,
    root_observation,
    sandbox::systemd_v2::SystemdSelectionV2,
    storage,
    systemd_identity::{Cancellation, ExpectedPhase, FixedSystemdReader, ObservedUnit},
    SqlReader, Store,
};
use lab_core::{calibration_admission::Ticket, LabError};
use std::{
    fs,
    fs::File,
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    time::{Duration, Instant},
};

/// Captured outside the writer transaction. Reconnects always check the new
/// socket's kernel peer against this same live service-manager invocation.
pub(crate) struct CalibrationPeer {
    daemon: ObservedUnit,
    sender: ObservedUnit,
    peer: Peer,
    target: TargetEnrollment,
    config_identity: FileIdentity,
    selection: Checked,
    wire: Vec<u8>,
    policy: lab_core::operating_policy::Document,
}

fn check_enrollment(
    store: &Store,
    ticket: &Ticket,
    target: &TargetEnrollment,
) -> Result<lab_core::operating_policy::Document, LabError> {
    let r = SqlReader(&store.connection);
    // A committed external call keeps its original reader even if a later
    // operating policy has replaced or paused new admissions.
    let (active, policy, policy_version) = if let Some(used) =
        lab_core::operating_policy::consumed(&r, &ticket.attempt_id)?
    {
        let owner = store
            .entity(&format!("operational_execution:{}", ticket.execution_id))?
            .ok_or_else(|| invalid("missing original calibration execution"))?;
        let mut binding: core::OperationalExecution =
            serde_json::from_value(owner.data).map_err(storage)?;
        if let Some(b)=lab_core::calibration_replacement::retained(&r,&ticket.attempt_id)?{
            need(binding.execution_id==b.execution_id && b.successor.digest()?==ticket.digest()?,
                "different consumed replacement owner")?;
            binding.admitted=b.admitted;
        }
        let original_id = &binding.admitted.activation.activation_id;
        let original = store
            .entity(&format!("authority_activation:{original_id}"))?
            .ok_or_else(|| invalid("missing original activation for committed read"))?;
        let a: core::ActivationData = serde_json::from_value(original.data).map_err(storage)?;
        let receipt = store
            .receipt(&used.consumption_command_id)?
            .ok_or_else(|| invalid("missing calibration start receipt"))?;
        let ticket_pin = ticket.digest()?;
        need(
            owner.version == 1
                && original.version == 1
                && &a.activation_id == original_id
                && core::document_id(&a.document)? == *original_id
                && binding.execution_id == ticket.execution_id
                && binding.admitted.activation.target_enrollment_sha256 == target_sha256(target)?
                && matches!(
                    binding.admitted.effect.effect,
                    core::Effect::CatechismCalibration { .. }
                )
                && used.execution_id == ticket.execution_id
                && used.worker_id == ticket.worker_id
                && used.consumption_command_id == format!("calibration-{ticket_pin}-start")
                && receipt.outcome["calibration_ticket_sha256"] == ticket_pin,
            "committed sender ownership differs",
        )?;
        let row = store
            .entity(&format!("operating_policy:{}", used.policy_id))?
            .ok_or_else(|| invalid("consumed calibration policy missing"))?;
        let policy: lab_core::operating_policy::Document =
            serde_json::from_value(row.data).map_err(storage)?;
        need(
            row.version == 1
                && policy.policy_id == used.policy_id
                && hash(&record(&policy)?) == used.policy_sha256
                && policy.activation_sha256 == a.activation_id,
            "consumed calibration policy differs from original",
        )?;
        (a, policy, used.policy_current_version)
    } else {
        let active = core::require_active(&r)?
            .ok_or_else(|| invalid("calibration activation missing"))?
            .1;
        let policy = lab_core::operating_policy::current(&r)?
            .ok_or_else(|| invalid("calibration operating policy missing"))?;
        let pointer = store
            .entity("operating_policy_current:active")?
            .ok_or_else(|| invalid("missing operating policy pointer"))?;
        (active, policy, pointer.version)
    };
    let [core::Capability::CatechismCalibration {
        capability_id,
        scope_id,
        execution_id,
        attempt_id,
        worker_id,
        specification_sha256,
        instrument_sha256,
        request_sha256,
        target_enrollment_sha256,
    }] = active.document.capabilities.as_slice()
    else {
        return Err(invalid("different active sender capability"));
    };
    need(
        active.document.profile == core::CALIBRATION_PROFILE
            && active.document.target_generation == ticket.generation
            && active.document.budget_id == ticket.budget_id
            && capability_id == &target.capability_id
            && target_sha256(target)? == *target_enrollment_sha256
            && scope_id == &ticket.scope_id
            && execution_id == &ticket.execution_id
            && attempt_id == &ticket.attempt_id
            && worker_id == &ticket.worker_id
            && specification_sha256 == &ticket.specification_sha256
            && instrument_sha256 == &ticket.instrument_sha256
            && request_sha256 == &ticket.request_sha256
            && ticket.digest()?
                == store
                    .archived_calibration_ticket(&ticket.digest()?)?
                    .digest()?
            && policy.policy_id == ticket.policy_id
            && policy_version == ticket.policy_pointer_version,
        "private sender differs from the current activation, ticket, or policy",
    )?;
    Ok(policy)
}

/// Preparation may retain the verified original configuration. It has no operation transport.
pub(crate) struct CalibrationInspection(CalibrationPeer);
impl CalibrationInspection {
    pub(crate) fn check(&self) -> Result<(),LabError> { self.0.check() }
    pub(crate) fn service_original(&self) -> Result<Vec<u8>,LabError> { self.0.service_original() }
    pub(crate) fn sender_selection_original(&self) -> Result<Vec<u8>,LabError> { self.0.sender_selection_original() }
}
impl CalibrationPeer {
    pub(crate) fn inspect_preparation(
        store: &Store, ticket: &Ticket, target: &TargetEnrollment, wire: &[u8],
        policy: &lab_core::operating_policy::Document, cancel: &Cancellation
    ) -> Result<CalibrationInspection,LabError> {
        let prepared=store.calibration_scope().and_then(|scope|scope.preparation())
            .ok_or_else(||invalid("private calibration preparation missing"))?;
        let [core::Capability::CatechismCalibration { capability_id,target_enrollment_sha256,.. }]
            = prepared.activation.capabilities.as_slice() else{return Err(invalid("different calibration capability"));};
        policy.validate_activation(&prepared.activation)?;
        need(ticket.digest()?==prepared.ticket.digest()? && policy==&prepared.policy
             && capability_id==&target.capability_id && target_sha256(target)?==*target_enrollment_sha256,
             "private preparation selects a different installation")?;
        let peer=Self::inspect(ticket,target,wire,policy.clone(),cancel)?;
        prepared.check_sender_selection(&peer.sender_selection_original()?)?;
        let deadline=monotonic_ns()?.checked_add(2_000_000_000).ok_or_else(||invalid("invalid peer observation clock"))?;
        // Verify both directions using the selected kernel peer. No frame or provider input is sent.
        drop(peer.connect(deadline)?);
        Ok(CalibrationInspection(peer))
    }
    pub(crate) fn acquire(
        store: &Store,
        ticket: &Ticket,
        target: &TargetEnrollment,
        wire: &[u8],
        cancel: &Cancellation,
    ) -> Result<Self, LabError> {
        let policy = check_enrollment(store, ticket, target)?;
        let peer=Self::inspect(ticket,target,wire,policy,cancel)?;
        if let Some(p)=store.calibration_scope().and_then(|s|s.preparation()){
            p.check_sender_selection(&peer.sender_selection_original()?)?;
        }
        Ok(peer)
    }
    fn inspect(ticket:&Ticket, target:&TargetEnrollment, wire:&[u8], policy:lab_core::operating_policy::Document,cancel:&Cancellation)
        -> Result<Self,LabError> {
        let (raw, config_identity) =
            root_observation::protected_config(&target.adapter_config.path, 64 * 1024)?;
        let intent = lab_core::catechism_calibration::policy_intent_sha256(&policy)?;
        let selection = check_service(&raw, &target.adapter_config.sha256, ticket, &intent, wire)?;
        let systemd: SystemdSelectionV2 =
            serde_json::from_value(selection.service.coordinator_systemd()).map_err(storage)?;
        let (daemon_unit, sender_unit) = systemd.provisioning_units()?;
        let ((duid, dgid), (uid, gid)) = systemd.provisioning_credentials();
        root_observation::client_identity(duid, dgid)?;
        need(
            uid != 0 && uid != duid,
            "dedicated calibration sender credentials differ",
        )?;
        let reader =
            FixedSystemdReader::new(systemd.provisioning_reader(), systemd.provisioning_bus()?)?;
        let daemon = reader
            .observe(&daemon_unit, ExpectedPhase::DaemonReadySelf, cancel)
            .map_err(|e| invalid(e.diagnostic_code()))?;
        let sender = reader
            .observe(&sender_unit, ExpectedPhase::SidecarReady, cancel)
            .map_err(|e| invalid(e.diagnostic_code()))?;
        sender.require_calibration_sidecar(&selection.selection_sha256)?;
        let peer = Peer {
            pid: i32::try_from(sender.main_pid()).map_err(storage)?,
            uid,
            gid,
        };
        let result = Self {
            daemon,
            sender,
            peer,
            target: target.clone(),
            config_identity,
            selection,
            wire: wire.to_vec(),
            policy,
        };
        result.check()?;
        Ok(result)
    }
    pub(crate) fn check(&self) -> Result<(), LabError> {
        self.daemon.check_lifetime()?;
        self.sender
            .require_calibration_sidecar(&self.selection.selection_sha256)?;
        let (raw, identity) =
            root_observation::protected_config(&self.target.adapter_config.path, 64 * 1024)?;
        need(
            identity == self.config_identity && hash(&raw) == self.target.adapter_config.sha256,
            "installed calibration sender configuration changed",
        )?;
        let root = &self.target.work_root;
        need(
            absolute(&root.path) && root.path == self.selection.service.journal_path,
            "sender journal differs from the enrolled path",
        )?;
        paths(&root.path)?;
        let m = fs::symlink_metadata(&root.path).map_err(storage)?;
        need(
            m.is_dir()
                && m.uid() == self.peer.uid
                && m.mode() & 0o7777 == 0o700
                && m.dev() == root.device
                && m.ino() == root.inode
                && m.dev() == self.selection.lower.journal_device
                && m.ino() == self.selection.lower.journal_inode,
            "dedicated sender journal identity differs",
        )
    }
    pub(crate) fn connect(&self, deadline_monotonic_ns: u64) -> Result<Socket, LabError> {
        self.check()?;
        let socket = connect_checked_peer(
            &self.selection.service.socket_path,
            &self.peer,
            deadline_monotonic_ns,
        )?;
        self.check()?;
        need(
            monotonic_ns()? < deadline_monotonic_ns,
            "calibration peer observation expired",
        )?;
        Ok(socket)
    }
    pub(crate) fn checked_sender_invocation(&self)->Result<(u32,String),LabError>{
        self.check()?;
        Ok((self.sender.main_pid(),self.sender.invocation_id().iter().map(|b|format!("{b:02x}")).collect()))
    }
    pub(crate) fn sender_selection_original(&self) -> Result<Vec<u8>, LabError> {
        record(&self.selection.service.selection)
    }
    pub(crate) fn service_original(&self) -> Result<Vec<u8>, LabError> {
        self.check()?;
        let (raw, id) =
            root_observation::protected_config(&self.target.adapter_config.path, 65536)?;
        need(
            id == self.config_identity && hash(&raw) == self.configuration_sha256(),
            "dedicated sender original differs",
        )?;
        Ok(raw)
    }
    pub(crate) fn target(&self) -> &TargetEnrollment {
        &self.target
    }
    pub(crate) fn selected_create(&self) -> (&serde_json::Value, &[u8]) {
        (&self.selection.lower.ticket, &self.wire)
    }
    pub(crate) fn policy_document(&self) -> &lab_core::operating_policy::Document {
        &self.policy
    }
    pub(crate) fn configuration_sha256(&self) -> &str {
        &self.target.adapter_config.sha256
    }
    pub(crate) fn selection_sha256(&self) -> &str {
        &self.selection.selection_sha256
    }
    pub(crate) fn workspace_id(&self) -> &str {
        &self.selection.lower.expected_workspace_id
    }
}

fn connect_checked_peer(path: &Path, selected: &Peer, deadline: u64) -> Result<Socket, LabError> {
    need(
        monotonic_ns()? < deadline,
        "calibration socket deadline passed",
    )?;
    let socket = Socket::connect(path, deadline)
        .map_err(|_| invalid("calibration sender is unreachable"))?;
    need(
        socket.peer().ok().as_ref() == Some(selected),
        "calibration socket has another peer",
    )?;
    Ok(socket)
}

#[cfg(test)]
mod peer_tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn kernel_peer_and_deadline_are_checked_before_sending_any_bytes() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("sender.sock");
        let listener = UnixListener::bind(&path).unwrap();
        let own = Peer {
            pid: std::process::id() as i32,
            uid: unsafe { libc::geteuid() },
            gid: unsafe { libc::getegid() },
        };
        let deadline = monotonic_ns().unwrap() + 1_000_000_000;
        assert!(connect_checked_peer(&path, &own, 0).is_err());
        for expected in [
            own.clone(),
            Peer {
                pid: own.pid + 1,
                ..own.clone()
            },
            Peer {
                uid: own.uid + 1,
                ..own.clone()
            },
            Peer {
                gid: own.gid + 1,
                ..own.clone()
            },
        ] {
            let selected = connect_checked_peer(&path, &expected, deadline);
            assert_eq!(selected.is_ok(), expected == own);
            drop(selected);
            let (mut connection, _) = listener.accept().unwrap();
            let mut byte = [0u8];
            assert_eq!(connection.read(&mut byte).unwrap(), 0);
        }
    }
}

fn live_context(store: &Store, ctx: &StartContext<'_>) -> Result<String, LabError> {
    let action = ctx.action_sha256()?;
    let r = SqlReader(&store.connection);
    let (pointer, active) =
        core::require_active(&r)?.ok_or_else(|| invalid("calibration activation unavailable"))?;
    let run = lab_core::execution::execution(&r, &ctx.ticket.execution_id)?.1;
    need(
        store.info()? == *ctx.tip
            && active == *ctx.active
            && pointer.version == ctx.admitted.activation.current_version
            && core::execution_binding(&r, &run)?.as_ref() == Some(ctx.admitted)
            && store.receipt(&ctx.claim.command_id)?.as_ref() == Some(ctx.receipt)
            && store.receipt(&ctx.consume.command_id)?.is_none(),
        "calibration start context changed",
    )?;
    check_enrollment(store, ctx.ticket, ctx.target)?;
    Ok(action)
}

/// Private issuance is create-once for the selected operation in its window.
/// Original challenge bytes can be shown to the administrator. A saved
/// challenge alone can never restore the in-memory deadline or grant a start.
pub(crate) struct CalibrationSourceChallenge {
    window: Window,
    pin: FilePin,
    file_identity: FileIdentity,
    raw: Vec<u8>,
    challenge: Challenge,
    deadline: Instant,
    prior: Window,
}
impl CalibrationSourceChallenge {
    pub(crate) fn issue(
        store: &Store,
        ctx: &StartContext<'_>,
        pin: &FilePin,
        prior_activation_id: &str,
    ) -> Result<Self, LabError> {
        let action = live_context(store, ctx)?;
        lab_core::validate_digest(prior_activation_id)?;
        let prior_record = store
            .entity(&format!("authority_activation:{prior_activation_id}"))?
            .ok_or_else(|| invalid("prior replacement activation missing"))?;
        let active: core::ActivationData =
            serde_json::from_value(prior_record.data).map_err(storage)?;
        need(
            active.activation_id == prior_activation_id
                && core::document_id(&active.document)? == prior_activation_id,
            "prior activation content differs",
        )?;
        let prior = crate::activation::calibration_operating::prior_window(
            &store.private_artifacts,
            &store.private_archives,
            &active,
        )?;
        let (raw, file_identity) =
            root_observation::protected_config(&pin.path, fence::MAX_WINDOW)?;
        need(hash(&raw) == pin.sha256, "calibration window pin differs")?;
        let w: Window = fence::parsed(&raw, fence::MAX_WINDOW)?;
        w.validate_for(Purpose::Calibration)?;
        crate::activation::calibration_operating::check_interval(&prior, &w)?;
        w.check_physical(store)?;
        need(
            w.generation == ctx.tip.generation
                && w.activation_sha256 == ctx.active.activation_id
                && w.original_fence == ctx.active.fence
                && w.original_fence == prior.original_fence
                && w.generation == prior.generation
                && w.retirement_receipt_sha256 == prior.retirement_receipt_sha256
                && w.region == prior.region
                && w.machine_id == prior.machine_id
                && w.ebs_serial == prior.ebs_serial
                && w.resource_set_sha256 == prior.resource_set_sha256
                && w.capture_enrollment_sha256 == prior.capture_enrollment_sha256
                && w.setup_snapshot_sha256 == prior.setup_snapshot_sha256,
            "calibration window changed source lineage",
        )?;
        let start = Instant::now();
        let now = fence::utc()?;
        let until = w
            .valid_until_unix_seconds
            .min(now.saturating_add(fence::MAX_AGE));
        need(
            w.valid_from_unix_seconds <= now && now < until,
            "calibration observation window is closed",
        )?;
        let mut nonce = [0u8; 32];
        File::open("/dev/urandom")
            .and_then(|mut f| f.read_exact(&mut nonce))
            .map_err(storage)?;
        let challenge = Challenge {
            schema: "catechism-calibration-source-challenge/1".into(),
            nonce: nonce.iter().map(|x| format!("{x:02x}")).collect(),
            action_sha256: action,
            activation_sha256: w.activation_sha256.clone(),
            generation: w.generation.clone(),
            head: ctx.tip.head.clone(),
            boot_id: w.boot_id.clone(),
            release_sha256: w.release_sha256.clone(),
            window_sha256: pin.sha256.clone(),
            issued_unix_seconds: now,
            expires_unix_seconds: until,
        };
        challenge.check_for(&w, &pin.sha256, Purpose::Calibration)?;
        cloud_fence::persist_challenge(&challenge)?;
        Ok(Self {
            window: w,
            pin: pin.clone(),
            file_identity,
            raw,
            prior,
            challenge,
            deadline: start + Duration::from_secs(until - now),
        })
    }
    pub(crate) fn challenge(&self) -> &Challenge {
        &self.challenge
    }
    pub(crate) fn expired(&self) -> Result<bool, LabError> {
        let now = fence::utc()?;
        Ok(Instant::now() >= self.deadline
            || now < self.challenge.issued_unix_seconds
            || now >= self.challenge.expires_unix_seconds)
    }
    pub(crate) fn finish(
        &self,
        store: &Store,
        ctx: &StartContext<'_>,
        peer: &CalibrationPeer,
    ) -> Result<CalibrationStart, LabError> {
        self.recheck(store, ctx)?;
        need(
            peer.target == *ctx.target,
            "calibration peer belongs to another enrollment",
        )?;
        // No frame, create or provider command is sent on this readiness check.
        let time_left = self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_secs(1));
        drop(peer.connect(monotonic_ns()?.saturating_add(time_left.as_nanos() as u64))?);
        let path = Path::new(cloud_fence::INBOX).join(format!("{}.json", self.challenge.nonce()));
        let (response, _) =
            root_observation::protected_mailbox_file(&path, fence::MAX_OBSERVATION, unsafe {
                libc::getegid()
            })?;
        let challenge = self.challenge.bytes()?;
        let interval = calibration_source::verify_records(
            ctx,
            &self.prior,
            &self.pin.sha256,
            &self.challenge.digest()?,
            Originals {
                window: &self.raw,
                challenge: &challenge,
                observation: &response,
            },
        )?;
        interval.check_wall_time(fence::utc()?)?;
        peer.check()?;
        self.recheck(store, ctx)?;
        let proof = FreshStartProof {
            request_hash: lab_core::request_hash(ctx.consume)?,
            generation: ctx.ticket.generation.clone(),
            activation: ctx.admitted.activation.clone(),
            sender_config_sha256: ctx.target.adapter_config.sha256.clone(),
            expires: self.deadline,
            current_access: None,
            role_access: None,
        };
        Ok(CalibrationStart {
            prior_activation_id: self.prior.activation_sha256.clone(),
            proof,
            window: self.raw.clone(),
            challenge,
            response,
        })
    }
    fn recheck(&self, store: &Store, ctx: &StartContext<'_>) -> Result<(), LabError> {
        need(
            Instant::now() < self.deadline
                && live_context(store, ctx)? == self.challenge.action_sha256(),
            "calibration source challenge expired or changed",
        )?;
        self.window.check_physical(store)?;
        let (raw, identity) =
            root_observation::protected_config(&self.pin.path, fence::MAX_WINDOW)?;
        let now = fence::utc()?;
        need(
            identity == self.file_identity
                && raw == self.raw
                && self.challenge.head == ctx.tip.head
                && self.challenge.issued_unix_seconds <= now
                && now < self.challenge.expires_unix_seconds
                && Instant::now() < self.deadline,
            "calibration source or its deadline changed",
        )
    }
}
pub(crate) struct CalibrationStart {
    pub(crate) prior_activation_id: String,
    pub(crate) proof: FreshStartProof,
    pub(crate) window: Vec<u8>,
    pub(crate) challenge: Vec<u8>,
    pub(crate) response: Vec<u8>,
}
