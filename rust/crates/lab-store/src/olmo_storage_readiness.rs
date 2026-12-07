//! Receipt-backed readiness for one explicitly selected pair of storage workers.
//! This projection neither issues work nor changes the obligations for earlier attempts.
use super::*;
use lab_core::{
    olmo_setup::{
        self as setup, bound_workspace as bound, marker_observation as marker,
        public_workspace as public, root_recovery as root, volume_markers,
    },
    olmo_setup_effect::{self as effect, Step},
    reserved_paid::digest,
};

pub enum Basis {
    Original {
        prepare_observation_id: String,
        verify_observation_id: String,
    },
    PublicWorkspace {
        release: Box<public::Release>,
    },
    BoundWorkspace {
        release: Box<bound::Release>,
    },
}

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct RoleReceipts {
    pub consume_id: String,
    pub consume_request_sha256: String,
    pub consume_sequence: u64,
    pub consume_head: String,
    pub observed_id: String,
    pub observed_request_sha256: String,
    pub observed_sequence: u64,
    pub observed_head: String,
    pub original_sha256: String,
    pub terminal_sha256: String,
    pub sandbox_id: String,
    pub task_id: String,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Reference {
    pub schema: &'static str,
    pub generation: String,
    pub sequence: u64,
    pub head: String,
    pub source: &'static str,
    pub release_sha256: Option<String>,
    pub steps: BTreeMap<String, RoleReceipts>,
}
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Readiness {
    pub reference: Reference,
    pub app_id: String,
    pub image_id: String,
    pub app_observation_id: String,
    pub image_observation_id: String,
    pub volume_ids: BTreeMap<String, String>,
}

fn mismatch() -> LabError {
    LabError::Conflict("OLMo workspace readiness evidence is missing or inconsistent".into())
}
fn require(ok: bool) -> Result<(), LabError> {
    if ok {
        Ok(())
    } else {
        Err(mismatch())
    }
}
fn string(value: &Value, key: &str) -> Result<String, LabError> {
    value[key]
        .as_str()
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .ok_or_else(mismatch)
}

/// Fetch the original command by indexed receipt, and verify both its canonical
/// request and its immutable event bytes before using any result in the projection.
fn indexed_event(
    conn: &Connection,
    tip: &StoreInfo,
    id: &str,
    kind: &str,
) -> Result<(Receipt, Event), LabError> {
    let rc = read_receipt(conn, id)?.ok_or_else(mismatch)?;
    let (previous, raw, preceding, following): (String, String, Option<String>, Option<String>) =
        conn.query_row(
            "SELECT e.previous_head,e.event_json,p.head,n.previous_head FROM events e
             LEFT JOIN events p ON p.sequence=e.sequence-1
             LEFT JOIN events n ON n.sequence=e.sequence+1
             WHERE e.command_id=?1 AND e.sequence=?2 AND e.request_hash=?3 AND e.head=?4",
            params![id, integer(rc.sequence)?, rc.request_hash, rc.head],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )
        .optional()
        .map_err(storage)?
        .ok_or_else(mismatch)?;
    let previous_bound = if rc.sequence == 1 {
        genesis(&tip.generation)?
    } else {
        preceding.ok_or_else(mismatch)?
    };
    require(
        previous_bound == previous
            && rc.sequence <= tip.sequence
            && event_hash(raw.as_bytes()) == rc.head,
    )?;
    if rc.sequence == tip.sequence {
        require(rc.head == tip.head)?;
    } else {
        require(following.as_ref() == Some(&rc.head))?;
    }
    let ev: Event = serde_json::from_str(&raw).map_err(storage)?;
    require(
        ev.generation == tip.generation
            && ev.sequence == rc.sequence
            && ev.previous_head == previous
            && ev.command.expected_head.as_ref() == Some(&previous)
            && ev.command.command_id == id
            && ev.command.command_type == kind
            && ev.request_hash == rc.request_hash
            && request_hash(&ev.command)? == rc.request_hash
            && ev.outcome == rc.outcome,
    )?;
    Ok((rc, ev))
}

fn role_receipts(
    issued: Receipt,
    seen: Receipt,
    original_sha256: String,
    terminal: &Value,
    sandbox_id: String,
    task_id: String,
) -> Result<RoleReceipts, LabError> {
    require(issued.sequence < seen.sequence)?;
    Ok(RoleReceipts {
        consume_id: issued.command_id,
        consume_request_sha256: issued.request_hash,
        consume_sequence: issued.sequence,
        consume_head: issued.head,
        observed_id: seen.command_id,
        observed_request_sha256: seen.request_hash,
        observed_sequence: seen.sequence,
        observed_head: seen.head,
        original_sha256,
        terminal_sha256: digest(terminal)?,
        sandbox_id,
        task_id,
    })
}

fn legacy_role(
    conn: &Connection,
    tip: &StoreInfo,
    d: &setup::Data,
    ctx: &effect::Context,
    step: Step,
    observed_id: &str,
) -> Result<RoleReceipts, LabError> {
    let corrected = d.root_recovery.is_some();
    let action = if corrected && step == Step::Prepare {
        &d.root_recovery.as_ref().ok_or_else(mismatch)?.prepare
    } else {
        d.actions
            .iter()
            .find(|a| a.step == step)
            .ok_or_else(mismatch)?
    };
    let (consume, observe) = if corrected {
        (root::CONSUME, root::OBSERVE)
    } else {
        (setup::CONSUME, setup::OBSERVE)
    };
    let (issued, ev) = indexed_event(conn, tip, &action.consumption_command_id, consume)?;
    let claim: setup::Consume = serde_json::from_value(ev.command.payload).map_err(storage)?;
    let (seen, ev) = indexed_event(conn, tip, observed_id, observe)?;
    let proof: setup::Observe = serde_json::from_value(ev.command.payload).map_err(storage)?;
    let sha = digest(&proof.original)?;
    require(
        proof.step == step
            && claim.step == step
            && action.step == step
            && proof.consumption_command_id == issued.command_id
            && action.operator_result_sha256.as_ref() == Some(&sha)
            && seen.outcome["operator_result_sha256"] == sha
            && claim.selection_sha256 == action.selection_sha256
            && proof.original["selection_sha256"] == claim.selection_sha256,
    )?;
    let (sandbox, task) = if corrected {
        require(
            issued.command_id == format!("olmo-setup-root-{}-01", step.label())
                && seen.command_id == format!("olmo-setup-root-{}-observed-01", step.label())
                && proof.original["consumption_head"] == issued.head,
        )?;
        effect::mount_wire::verify_result(step, ctx, &root::selection(d, step)?, &proof.original)?
    } else {
        effect::verify_result(step, ctx, &proof.original)?;
        let evidence = &proof.original["evidence"];
        (
            string(evidence, "sandbox_id")?,
            string(evidence, "task_id")?,
        )
    };
    require(
        action.sandbox_id.as_ref() == Some(&sandbox) && action.task_id.as_ref() == Some(&task),
    )?;
    let terminal = seen.outcome.clone(); // Original setup has no separate terminal projection.
    role_receipts(issued, seen, sha, &terminal, sandbox, task)
}

// Both workspace protocols use the same action/observation types, but qualify
// different create wires and receipt semantics. Never substitute one for the other.
enum Workspace<'a> {
    Public(&'a public::Release),
    Bound(&'a bound::Release),
}

fn workspace_role(
    conn: &Connection,
    tip: &StoreInfo,
    stage: &Workspace<'_>,
    role: &str,
    action: &volume_markers::Action,
) -> Result<RoleReceipts, LabError> {
    let (owner, observed, consume_type, observe_type) = match stage {
        Workspace::Public(_) => (
            public::id(role, "consume"),
            public::id(role, "observed"),
            public::CONSUME,
            public::OBSERVE,
        ),
        Workspace::Bound(r) => {
            let sha = r.sha256()?;
            (
                bound::id(&sha, role, "consume"),
                bound::id(&sha, role, "observed"),
                bound::CONSUME,
                bound::OBSERVE,
            )
        }
    };
    let (issued, claim) = indexed_event(conn, tip, &owner, consume_type)?;
    let (seen, event) = indexed_event(conn, tip, &observed, observe_type)?;
    let proof: volume_markers::Observation =
        serde_json::from_value(event.command.payload.clone()).map_err(storage)?;
    let terminal = match stage {
        Workspace::Public(r) => {
            public::validate(&claim.command)?;
            public::validate(&event.command)?;
            let q: public::Consume =
                serde_json::from_value(claim.command.payload).map_err(storage)?;
            require(
                q.release == **r
                    && q.role == role
                    && issued.outcome["request_sha256"] == q.request_sha256,
            )?;
            public::bound_terminal(r, &proof)?
        }
        Workspace::Bound(r) => {
            bound::validate(&claim.command)?;
            bound::validate(&event.command)?;
            let q: bound::Consume =
                serde_json::from_value(claim.command.payload).map_err(storage)?;
            let sha = r.sha256()?;
            require(
                q.release == **r
                    && q.role == role
                    && issued.outcome["request_sha256"] == q.request_sha256
                    && issued.outcome["release_sha256"] == sha
                    && seen.outcome["release_sha256"] == sha,
            )?;
            bound::bound_terminal(r, &proof, &issued.head)?
        }
    };
    let sha = digest(&proof.original)?;
    require(
        proof.role == role
            && proof.consumption_command_id == owner
            && proof.consumption_request_sha256 == issued.request_hash
            && proof.original["consumption_head"] == issued.head
            && action.consumption_request_sha256 == issued.request_hash
            && action.consumption_head.as_ref() == Some(&issued.head)
            && action.verified_observation_sha256.as_ref() == Some(&sha)
            && action.terminal.as_ref() == Some(&terminal)
            && !action.uncertain
            && action.ledger.status() == lab_accounting::Status::Completed
            && issued.outcome["role"] == role
            && seen.outcome["role"] == role
            && seen.outcome["terminal"] == terminal
            && terminal["success"] == true
            && terminal["original_sha256"] == sha,
    )?;
    role_receipts(
        issued,
        seen,
        sha,
        &terminal,
        string(&terminal, "sandbox_id")?,
        string(&terminal, "task_id")?,
    )
}

fn bound_source(
    conn: &Connection,
    tip: &StoreInfo,
    d: &setup::Data,
    r: &bound::Release,
) -> Result<(), LabError> {
    bound::prior(d, r)?;
    let diag = d.marker_observation.as_ref().ok_or_else(mismatch)?;
    let (issued, claim) = indexed_event(conn, tip, marker::CONSUME_ID, marker::CONSUME)?;
    let (seen, event) = indexed_event(conn, tip, marker::OBSERVE_ID, marker::OBSERVE)?;
    let q: marker::Consume = serde_json::from_value(claim.command.payload).map_err(storage)?;
    let obs: volume_markers::Observation =
        serde_json::from_value(event.command.payload).map_err(storage)?;
    require(
        issued.sequence < seen.sequence
            && seen.sequence == r.predecessor_sequence
            && seen.head == r.predecessor_head
            && seen.command_id == r.predecessor_command_id
            && seen.request_hash == r.predecessor_request_sha256
            && q.release == diag.release
            && q.role == marker::ROLE
            && q.request_sha256 == diag.release.request_sha256
            && obs.role == marker::ROLE
            && obs.consumption_command_id == issued.command_id
            && obs.consumption_request_sha256 == issued.request_hash
            && diag.action.consumption_request_sha256 == issued.request_hash
            && diag.action.consumption_head.as_ref() == Some(&issued.head)
            && digest(&obs.original)? == r.predecessor_observation_sha256
            && diag.action.terminal.as_ref() == Some(&seen.outcome["terminal"])
            && marker::bound_terminal(&diag.release, &obs, &issued.head)?
                == seen.outcome["terminal"],
    )?;
    // The measured correction is a successor to the retained failed public
    // prepare. It cannot retroactively qualify that original job.
    let old = d.public_workspace.as_ref().ok_or_else(mismatch)?;
    let old_action = old.actions.get("prepare").ok_or_else(mismatch)?;
    let (owner, claim) = indexed_event(
        conn,
        tip,
        &public::id("prepare", "consume"),
        public::CONSUME,
    )?;
    let (prior, event) = indexed_event(
        conn,
        tip,
        &diag.release.predecessor_command_id,
        public::OBSERVE,
    )?;
    let q: public::Consume = serde_json::from_value(claim.command.payload).map_err(storage)?;
    let obs: volume_markers::Observation =
        serde_json::from_value(event.command.payload).map_err(storage)?;
    let failed = public::bound_terminal(&old.release, &obs)?;
    require(
        q.role == "prepare"
            && q.release == old.release
            && q.request_sha256 == old.release.cpu.prepare.request_sha256
            && owner.sequence < prior.sequence
            && prior.sequence < issued.sequence
            && prior.command_id == public::id("prepare", "observed")
            && prior.head == diag.release.predecessor_head
            && prior.request_hash == diag.release.predecessor_request_sha256
            && obs.role == "prepare"
            && obs.consumption_command_id == owner.command_id
            && obs.consumption_request_sha256 == owner.request_hash
            && obs.original["consumption_head"] == owner.head
            && old_action.consumption_head.as_ref() == Some(&owner.head)
            && old_action.consumption_request_sha256 == owner.request_hash
            && old_action.terminal.as_ref() == Some(&failed)
            && old_action.verified_observation_sha256.is_none()
            && failed["original_sha256"] == digest(&obs.original)?
            && marker::previous_failure(&failed)
            && failed == prior.outcome["terminal"],
    )
}

fn resolve_checked(
    conn: &Connection,
    tip: &StoreInfo,
    basis: &Basis,
) -> Result<Readiness, LabError> {
    require(read_info(conn)? == *tip)?;
    let row = read_entity(conn, setup::KEY)?.ok_or_else(mismatch)?;
    let (id, kind): (String, String) = conn.query_row(
        "SELECT e.command_id,json_extract(e.event_json,'$.command.type') FROM entities s JOIN events e ON e.sequence=s.updated_sequence WHERE s.key=?1",
        [setup::KEY], |q| Ok((q.get(0)?, q.get(1)?))
    ).optional().map_err(storage)?.ok_or_else(mismatch)?;
    let (_, event) = indexed_event(conn, tip, &id, &kind)?;
    require(
        row.kind == setup::KIND
            && event
                .writes
                .iter()
                .filter(|w| w.key == setup::KEY)
                .eq([&row]),
    )?;
    let d: setup::Data = serde_json::from_value(row.data).map_err(storage)?;
    require(
        d.allocation.generation == tip.generation
            && d.allocation.scope_sha256 == setup::SCOPE
            && d.actions
                .iter()
                .take(4)
                .map(|a| a.step)
                .eq(setup::STAGES[..4].iter().copied())
            && d.actions.iter().take(4).all(|a| d.observed(a))
            && d.volume_ids.len() == 3
            && ["assets", "publication", "scratch"]
                .iter()
                .all(|k| d.volume_ids.contains_key(*k))
            && d.volume_ids.values().collect::<BTreeSet<_>>().len() == 3,
    )?;
    let ctx = effect::Context {
        app_id: d.allocation.app_id.clone(),
        image_id: d.allocation.image_id.clone(),
        volume_ids: d.volume_ids.clone(),
    };
    let mut steps = BTreeMap::new();
    let (source, release_sha256) = match basis {
        Basis::Original {
            prepare_observation_id,
            verify_observation_id,
        } => {
            for (step, id) in [
                (Step::Prepare, prepare_observation_id),
                (Step::Verify, verify_observation_id),
            ] {
                steps.insert(
                    step.label().into(),
                    legacy_role(conn, tip, &d, &ctx, step, id)?,
                );
            }
            (
                if d.root_recovery.is_some() {
                    "root_recovery"
                } else {
                    "original"
                },
                None,
            )
        }
        Basis::PublicWorkspace { .. } | Basis::BoundWorkspace { .. } => {
            // Same application, image and three ordered backend grants as both CPU protocols.
            effect::mount_wire::operation(Step::Verify, &ctx)?;
            let (stage, actions, sha) = match basis {
                Basis::PublicWorkspace { release: r } => {
                    r.validate()?;
                    let e = d.public_workspace.as_ref().ok_or_else(mismatch)?;
                    let m = &d.volume_markers.as_ref().ok_or_else(mismatch)?.release;
                    require(
                        e.release == **r
                            && d.allocation.generation == r.generation
                            && d.allocation.budget_approval_sha256 == r.budget_approval_sha256
                            && m.selection_sha256 == r.marker_selection_sha256
                            && m.cpu.input_sha256 == r.cpu.input_sha256
                            && ["scratch", "publication"].iter().all(|k| {
                                m.selection
                                    .markers
                                    .get(*k)
                                    .is_some_and(|g| d.volume_ids.get(*k) == Some(&g.volume_id))
                            }),
                    )?;
                    (Workspace::Public(r), &e.actions, digest(r)?)
                }
                Basis::BoundWorkspace { release: r } => {
                    let sha = r.sha256()?;
                    let e = d.bound_workspaces.get(&sha).ok_or_else(mismatch)?;
                    require(d.bound_workspaces.len() == 1 && e.release == **r)?;
                    bound_source(conn, tip, &d, r)?;
                    (Workspace::Bound(r), &e.actions, sha)
                }
                Basis::Original { .. } => unreachable!(),
            };
            require(actions.len() == 2)?;
            for role in ["prepare", "verify"] {
                steps.insert(
                    role.into(),
                    workspace_role(
                        conn,
                        tip,
                        &stage,
                        role,
                        actions.get(role).ok_or_else(mismatch)?,
                    )?,
                );
            }
            (
                match stage {
                    Workspace::Public(_) => "public_workspace",
                    Workspace::Bound(_) => "bound_workspace",
                },
                Some(sha),
            )
        }
    };
    let prepare = &steps["prepare"];
    let verify = &steps["verify"];
    require(
        prepare.observed_sequence < verify.consume_sequence
            && prepare.sandbox_id != verify.sandbox_id
            && prepare.task_id != verify.task_id,
    )?;
    Ok(Readiness {
        reference: Reference {
            schema: "olmo-workspace-readiness/1",
            generation: tip.generation.clone(),
            sequence: tip.sequence,
            head: tip.head.clone(),
            source,
            release_sha256,
            steps,
        },
        app_id: ctx.app_id,
        image_id: ctx.image_id,
        app_observation_id: d.allocation.app_observation_id,
        image_observation_id: d.allocation.image_observation_id,
        volume_ids: ctx.volume_ids,
    })
}

pub(crate) fn resolve(
    conn: &Connection,
    tip: &StoreInfo,
    basis: &Basis,
) -> Result<Readiness, LabError> {
    if let Basis::BoundWorkspace { release } = basis {
        release.validate_production()?;
    }
    // Admission can pass its existing transaction. Standalone readers get a
    // single deferred snapshot even when a writer advances another connection.
    if !conn.is_autocommit() {
        return resolve_checked(conn, tip, basis);
    }
    let tx = conn.unchecked_transaction().map_err(storage)?;
    let result = resolve_checked(&tx, tip, basis)?;
    tx.commit().map_err(storage)?;
    Ok(result)
}

/// Recheck the exact pair on the current ledger, then reconstruct the original
/// stopped reference. Later admissions may advance the ledger while the cold
/// worker's immutable observation continues to identify the accepted boundary.
pub(crate) fn resolve_bound_at(
    conn: &Connection,
    current_tip: &StoreInfo,
    release: &bound::Release,
    captured_tip: &StoreInfo,
) -> Result<Readiness, LabError> {
    let basis = Basis::BoundWorkspace {
        release: Box::new(release.clone()),
    };
    let current = resolve(conn, current_tip, &basis)?;
    at_cold_verifier(current, current_tip, captured_tip)
}

fn at_cold_verifier(
    mut ready: Readiness,
    current: &StoreInfo,
    captured: &StoreInfo,
) -> Result<Readiness, LabError> {
    let verifier = ready.reference.steps.get("verify").ok_or_else(mismatch)?;
    require(
        ready.reference.source == "bound_workspace"
            && ready.reference.generation == current.generation
            && ready.reference.sequence == current.sequence
            && ready.reference.head == current.head
            && captured.generation == current.generation
            && captured.schema_version == current.schema_version
            && captured.sequence <= current.sequence
            && verifier.observed_head == captured.head
            && verifier.observed_sequence == captured.sequence,
    )?;
    ready.reference.head.clone_from(&captured.head);
    ready.reference.sequence = captured.sequence;
    Ok(ready)
}

impl Store {
    pub fn olmo_storage_readiness(
        &self,
        expected_tip: &StoreInfo,
        basis: &Basis,
    ) -> Result<Readiness, LabError> {
        resolve(&self.connection, expected_tip, basis)
    }
}

#[cfg(test)]
pub(crate) fn resolve_generated(
    conn: &Connection,
    tip: &StoreInfo,
    basis: &Basis,
) -> Result<Readiness, LabError> {
    resolve_checked(conn, tip, basis)
}

#[cfg(test)]
pub(crate) fn resolve_generated_bound_at(
    conn: &Connection,
    current: &StoreInfo,
    release: &bound::Release,
    captured: &StoreInfo,
) -> Result<Readiness, LabError> {
    let basis = Basis::BoundWorkspace {
        release: Box::new(release.clone()),
    };
    at_cold_verifier(resolve_checked(conn, current, &basis)?, current, captured)
}
