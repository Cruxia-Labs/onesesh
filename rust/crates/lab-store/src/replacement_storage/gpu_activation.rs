//! The three paused, local transitions between verified CPU setup and GPU role admission.
use super::*;
use canonical_storage::stopped_checkpoint::{RootCut, StorageCut};
use lab_core::{activation as act, olmo_setup, olmo_setup::bound_workspace as bound, operating_policy as policy};

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundWorkspaceLineage {
    pub schema: String,
    pub release: bound::Release,
    pub readiness_sha256: String,
}

fn present_lineage<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Option<BoundWorkspaceLineage>, D::Error> {
    BoundWorkspaceLineage::deserialize(deserializer).map(Some)
}

pub(super) fn workspace_capture_sequence(r: &bound::Release, sequence: u64) -> bool {
    matches!(sequence.checked_sub(r.predecessor_sequence), Some(4..=6))
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuActivationEnrollment {
    pub handoff: StorageCut,
    #[serde(default, deserialize_with = "present_lineage")]
    pub workspace_lineage: Option<BoundWorkspaceLineage>,
    pub predecessor_activation_sha256: String,
    pub predecessor_policy_id: String,
    pub activation_document: Value,
    pub policy_document: Value,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GpuDiskCheckpoint {
    pub database: ForwardDiskCheckpoint,
    pub journals: canonical_storage::SealedStoragePins,
    #[serde(default, deserialize_with = "present_name_recovery")]
    pub preparation_name_recovery: Option<PreparationNameRecovery>,
}
fn present_name_recovery<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Option<PreparationNameRecovery>, D::Error> {
    PreparationNameRecovery::deserialize(d).map(Some)
}

const PHASES: [(&str, &str); 3] = [
    ("revoke", "authority.handoff_revoke"),
    ("activate", "authority.handoff_activate"),
    ("policy", "operating_policy.install"),
];

/// Only setup, control and the two current pointers need content. The other
/// selected entities supply versions to the closed transition envelopes.
pub struct GpuActivationReadScope {
    pub content_keys: BTreeSet<String>,
    pub version_keys: BTreeSet<String>,
    pub receipt_ids: BTreeSet<String>,
    pub reason_sha256: String,
}

fn digest(v: &Value) -> Result<String, LabError> {
    Ok(sagrada_lab::sha256(&canonical_record_bytes(v)?))
}

impl GpuActivationEnrollment {
    pub(super) fn documents(&self) -> Result<(act::ActivationDocument, policy::Document), LabError> {
        let doc: act::ActivationDocument =
            serde_json::from_value(self.activation_document.clone()).map_err(storage)?;
        let p: policy::Document =
            serde_json::from_value(self.policy_document.clone()).map_err(storage)?;
        act::validate_document(&doc)?;
        let successor = act::document_id(&doc)?;
        p.validate()?;
        p.validate_activation(&doc)?;
        require(
            matches!(doc.capabilities.as_slice(), [act::Capability::Olmo { capability_id, .. }] if capability_id == "olmo-three-updates")
                && doc.profile == act::OLMO_PROFILE
                && doc.schema_version == 7
                && successor == digest(&self.activation_document)?
                && successor != self.predecessor_activation_sha256
                && p.policy_id == format!("olmo-three-updates-{}", &successor[..24])
                && p.policy_id != self.predecessor_policy_id
                && p.activation_sha256 == successor
                && p.maximum_gpu_jobs == 1
                && p.capabilities == ["olmo-three-updates"]
                && p.local_tiny_predecessor_policy_id.is_none()
                && serde_json::to_value(&p).map_err(storage)? == self.policy_document,
            "incorrect GPU activation or operating-policy selection",
        )?;
        lab_core::validate_digest(&self.predecessor_activation_sha256)?;
        lab_core::validate_id(&self.predecessor_policy_id)?;
        lab_core::validate_digest(self.handoff.snapshot_sha256.as_deref().unwrap_or_default())?;
        require(
            self.handoff.schema == "olmo-stopped-publication-storage/1",
            "incorrect GPU storage handoff",
        )?;
        let [act::Capability::Olmo { campaign, .. }] = doc.capabilities.as_slice() else {
            return Err(storage("missing OLMo campaign"));
        };
        match (&self.workspace_lineage, &campaign.workspace_readiness_sha256) {
            (None, None) => (),
            (Some(lineage), Some(pin)) => {
                lineage.release.validate_production()?;
                require(lineage.schema == "olmo-gpu-bound-workspace-lineage/1"
                    && pin == &lineage.readiness_sha256
                    && lineage.release.generation == doc.target_generation
                    && workspace_capture_sequence(&lineage.release, self.handoff.sequence),
                    "GPU campaign belongs to another storage verification")?;
            }
            _ => return Err(storage("GPU campaign and enrolled storage basis differ")),
        }
        // Numerical and cost ceilings from the fixed five-role scientific selection.
        let limits = [
            (300, 600, 1_728_000_000),
            (600, 900, 2_592_000_000),
            (1800, 2100, 6_048_000_000),
            (900, 1200, 3_456_000_000),
            (900, 1200, 3_456_000_000),
        ];
        require(
            campaign.rate_evidence_sha256
                == "d50c2625ef901b9e91d29bf5724f7953ed88cdaeaeb815382baf8a10a1c48064"
                && lab_core::olmo::ROLES
                    .iter()
                    .zip(limits)
                    .all(|(role, limits)| {
                        let stage = &campaign.stages[role];
                        (
                            stage.timeout_seconds,
                            stage.maximum_billable_seconds,
                            stage.reservation_nano_usd.get(),
                        ) == limits
                    }),
            "GPU activation exceeds its selected scientific terms",
        )?;
        Ok((doc, p))
    }

    fn selected_storage_receipt(&self) -> Result<String, LabError> {
        match &self.workspace_lineage {
            None => Ok(CPU_WINDOW_CLOSE.to_owned()),
            Some(l) => Ok(bound::id(&l.release.sha256()?, "verify", "observed")),
        }
    }

    pub(super) fn selected_capture(&self) -> bool {
        match &self.workspace_lineage {
            None => (1401..=1408).contains(&self.handoff.sequence),
            Some(l) => workspace_capture_sequence(&l.release, self.handoff.sequence),
        }
    }

    fn select(&self, c: &Envelope) -> Result<usize, LabError> {
        lab_core::validate_envelope(c)?;
        let (doc, p) = self.documents()?;
        let new = &p.activation_sha256;
        let index = PHASES
            .iter()
            .position(|(phase, kind)| {
                c.command_type == *kind
                    && c.command_id == format!("olmo-activation-{}-{phase}", &new[..24])
            })
            .ok_or_else(|| LabError::Invalid("unselected GPU activation transition".into()))?;
        let keys = self.phase_keys(index, &doc, &p);
        let expected = match index {
            0 => json!({"activation_id":self.predecessor_activation_sha256,
                "reason_sha256":digest(&self.reason_record(new))?}),
            1 => json!({"activation_sha256":new}),
            _ => self.policy_document.clone(),
        };
        require(
            c.schema_version == 2
                && c.expected_head.is_some()
                && c.payload == expected
                && keys.iter().eq(c.preconditions.keys()),
            "incorrect GPU activation envelope",
        )?;
        Ok(index)
    }

    fn phase_keys(
        &self,
        index: usize,
        doc: &act::ActivationDocument,
        p: &policy::Document,
    ) -> BTreeSet<String> {
        let mut keys = BTreeSet::from([
            "authority_handoff_current:active".into(),
            format!("authority_handoff:{}", doc.handoff_id),
            format!("authority_activation_current:{}", doc.handoff_id),
            "lab:control".into(),
            "budget:legacy".into(),
            "olmo_setup:original".into(),
            "operating_policy_current:active".into(),
        ]);
        match index {
            0 => {}
            1 => {
                keys.insert(format!("authority_activation:{}", p.activation_sha256));
            }
            _ => {
                keys.insert(format!("operating_policy:{}", p.policy_id));
                keys.insert(format!("operating_policy:{}", self.predecessor_policy_id));
                if let Some(s) = &p.result_storage {
                    if s.variable_pool.is_some() {
                        keys.insert("policy_tiny_result_migration:active".into());
                        keys.insert(format!("policy_tiny_result_usage:{}", s.plan_sha256));
                    }
                }
            }
        }
        keys
    }

    pub fn read_scope(&self) -> Result<GpuActivationReadScope, LabError> {
        let (doc, p) = self.documents()?;
        let content_keys = BTreeSet::from([
            String::from("lab:control"),
            String::from("olmo_setup:original"),
            String::from("operating_policy_current:active"),
            format!("authority_activation_current:{}", doc.handoff_id),
        ]);
        let mut version_keys: BTreeSet<_> = (0..PHASES.len())
            .flat_map(|i| self.phase_keys(i, &doc, &p))
            .collect();
        version_keys.retain(|k| !content_keys.contains(k));
        let mut receipt_ids: BTreeSet<_> = PHASES
            .iter()
            .map(|(phase, _)| format!("olmo-activation-{}-{phase}", &p.activation_sha256[..24]))
            .collect();
        receipt_ids.insert(self.selected_storage_receipt()?);
        Ok(GpuActivationReadScope {
            content_keys,
            version_keys,
            receipt_ids,
            reason_sha256: digest(&self.reason_record(&p.activation_sha256))?,
        })
    }

    fn reason_record(&self, new: &str) -> Value {
        if let Some(l) = &self.workspace_lineage {
            return json!({"schema":"olmo-science-activation-reason/2","predecessor":self.predecessor_activation_sha256,
                "successor":new,"storage_verification_head":self.handoff.head,"workspace_readiness_sha256":l.readiness_sha256,
                "science_scope_sha256":olmo_setup::SCOPE,"reason":"Activate the five supervised OLMo roles after successful CPU and volume setup."});
        }
        json!({"schema":"olmo-science-activation-reason/1","predecessor":self.predecessor_activation_sha256,
            "successor":new,"setup_close_head":self.handoff.head,"science_scope_sha256":olmo_setup::SCOPE,
            "reason":"Activate the five supervised OLMo roles after successful CPU and volume setup."})
    }

    pub fn validate_command(&self, command: &Envelope) -> Result<(), LabError> {
        self.select(command).map(|_| ())
    }

    pub(crate) fn validate_reason(&self, bytes: &[u8], tip: &StoreInfo) -> Result<(), LabError> {
        let (_, policy) = self.documents()?;
        require(
            tip.sequence == self.handoff.sequence
                && tip.head == self.handoff.head
                && bytes == canonical_record_bytes(&self.reason_record(&policy.activation_sha256))?,
            "GPU activation reason or selected phase differs",
        )
    }

    pub(crate) fn check_next(&self, c: &Envelope, prior: &StoreInfo) -> Result<(), LabError> {
        require(
            prior.sequence.checked_sub(self.handoff.sequence) == Some(self.select(c)? as u64)
                && c.expected_head.as_ref() == Some(&prior.head),
            "GPU activation phase or previous head differs",
        )
    }

    pub(super) fn verify_scientific_lineage(
        &self,
        db: &Connection,
        tip: &StoreInfo,
        n: u64,
        paused: bool,
    ) -> Result<(), LabError> {
        let (doc, p) = self.documents()?;
        let data = |key: &str| {
            read_entity(db, key)?
                .map(|v| v.data)
                .ok_or_else(|| LabError::Invalid("missing GPU handoff entity".into()))
        };
        let setup = olmo_setup::current(&SqlReader(db))?
            .ok_or_else(|| storage("missing original CPU setup"))?;
        let [act::Capability::Olmo { campaign, .. }] = doc.capabilities.as_slice() else {
            return Err(storage("incorrect GPU capability"));
        };
        let storage_ready = if let Some(l) = &self.workspace_lineage {
            let cut = StoreInfo { sequence: self.handoff.sequence, head: self.handoff.head.clone(), ..tip.clone() };
            let ready = crate::olmo_storage_readiness::resolve_bound_at(db, tip, &l.release, &cut)?;
            lab_core::reserved_paid::digest(&ready.reference)? == l.readiness_sha256
                && ready.volume_ids == setup.volume_ids
                && ready.app_id == setup.allocation.app_id
                && ready.image_id == setup.allocation.image_id
        } else {
            setup.root_recovery.as_ref().is_some_and(|r| r.prepare.operator_result_sha256.is_some())
                && setup.actions.iter().map(|a| a.step).eq(olmo_setup::STAGES)
                && setup.actions.iter().all(|a| setup.observed(a))
        };
        require(
            storage_ready && setup.activation_id.as_ref() == Some(&self.predecessor_activation_sha256)
                && setup.seed_recovery.as_ref().is_some_and(|r| r.operator_result_sha256.is_some())
                && setup.allocation.scope_sha256 == olmo_setup::SCOPE
                && setup.volume_ids.len() == 3
                && setup.volume_ids.get("assets") == Some(&campaign.asset_volume_id)
                && setup.volume_ids.get("scratch") == Some(&campaign.scratch_volume_id)
                && setup.volume_ids.get("publication") == Some(&campaign.publication_volume_id)
                && doc.target_generation == tip.generation
                && p.generation == tip.generation,
            "GPU campaign does not continue the completed CPU research",
        )?;
        let old = data(&format!(
            "authority_activation:{}",
            self.predecessor_activation_sha256
        ))?;
        let mut expected = old["document"].clone();
        require(
            digest(&expected)? == self.predecessor_activation_sha256,
            "incorrect predecessor GPU activation",
        )?;
        for field in [
            "schema_version",
            "profile",
            "enrollment_sha256",
            "capabilities",
        ] {
            expected[field] = self.activation_document[field].clone();
        }
        require(
            expected == self.activation_document,
            "GPU activation changed inherited authority",
        )?;
        let mut policy = data(&format!("operating_policy:{}", self.predecessor_policy_id))?;
        require(
            policy["activation_sha256"] == self.predecessor_activation_sha256
                && policy["policy_id"] == self.predecessor_policy_id,
            "incorrect predecessor GPU operating policy",
        )?;
        for field in [
            "policy_id",
            "activation_sha256",
            "host_enrollment_sha256",
            "capabilities",
            "maximum_gpu_jobs",
        ] {
            policy[field] = self.policy_document[field].clone();
        }
        policy
            .as_object_mut()
            .ok_or_else(|| storage("incorrect retained policy"))?
            .remove("local_tiny_predecessor_policy_id");
        let pointer = data(&format!("authority_activation_current:{}", doc.handoff_id))?;
        let selected = if n < 2 {
            &self.predecessor_activation_sha256
        } else {
            &p.activation_sha256
        };
        let policy_id = if n < 3 {
            &self.predecessor_policy_id
        } else {
            &p.policy_id
        };
        require(
            policy == self.policy_document
                && data("lab:control")? == json!({"paused":paused})
                && pointer["handoff_id"] == doc.handoff_id
                && pointer["active"] == (n != 1)
                && pointer["activation_id"].as_str() == Some(selected)
                && data("operating_policy_current:active")?["policy_id"].as_str()
                    == Some(policy_id),
            "GPU policy, pause or activation pointer differs",
        )
    }

    pub(super) fn check_history(
        &self,
        db: &Connection,
        origin: &StoreInfo,
        tip: &StoreInfo,
    ) -> Result<(), LabError> {
        let mut prior = StoreInfo {
            head: self.handoff.head.clone(),
            sequence: self.handoff.sequence,
            ..origin.clone()
        };
        if let Some(l) = &self.workspace_lineage {
            let setup = olmo_setup::current(&SqlReader(db))?.ok_or_else(|| storage("missing original CPU setup"))?;
            let releases = marker_observation::Releases::from_retained_setup(&setup)?;
            bound_workspace::check_suffix(db, origin, &prior, &releases, &l.release)?;
        } else {
            check_cpu_suffix(db, origin, &prior)?;
        }
        let close = read_receipt(db, &self.selected_storage_receipt()?)?
            .ok_or_else(|| storage("missing selected storage close"))?;
        let n = tip
            .sequence
            .checked_sub(prior.sequence)
            .filter(|n| *n <= 3)
            .ok_or_else(|| storage("unselected GPU suffix"))?;
        require(
            prior.head == close.head
                && prior.sequence == close.sequence
                && origin.generation == tip.generation
                && origin.schema_version == tip.schema_version,
            "GPU close differs",
        )?;
        for offset in 0..n {
            let seq = prior.sequence + 1;
            let (raw, head): (String, String) = db
                .query_row(
                    "SELECT event_json,head FROM events WHERE sequence=?1",
                    [integer(seq)?],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .map_err(storage)?;
            let e: Event = serde_json::from_str(&raw).map_err(storage)?;
            self.check_next(&e.command, &prior)?;
            let receipt = read_receipt(db, &e.command.command_id)?
                .ok_or_else(|| storage("missing GPU activation receipt"))?;
            require(
                e.sequence == seq
                    && e.generation == prior.generation
                    && e.previous_head == prior.head
                    && head == event_hash(raw.as_bytes())
                    && receipt.head == head
                    && receipt.sequence == seq
                    && receipt.request_hash == request_hash(&e.command)?
                    && receipt.outcome == e.outcome
                    && e.outcome["dispatch_authorized"] == false
                    && match offset {
                        0 => {
                            e.outcome["active"] == false
                                && e.outcome["obligations_preserved"] == true
                                && e.outcome["activation_id"] == self.predecessor_activation_sha256
                        }
                        1 => {
                            e.outcome["active"] == true
                                && e.outcome["lab_paused"] == true
                                && e.outcome["activation_id"]
                                    == self.policy_document["activation_sha256"]
                        }
                        _ => {
                            e.outcome["lab_paused"] == true
                                && e.outcome["activation_sha256"]
                                    == self.policy_document["activation_sha256"]
                                && e.outcome["policy_id"] == self.policy_document["policy_id"]
                        }
                    },
                "GPU activation receipt differs",
            )?;
            prior.sequence = seq;
            prior.head = head;
        }
        require(&prior == tip, "GPU tip differs")
    }

    pub(super) fn check_storage(
        &self,
        source: &canonical_storage::SealedStoragePins,
        now: &canonical_storage::SealedStoragePins,
        a: &ArtifactStore,
        p: &ArtifactStore,
        l: &ArchiveStore,
    ) -> Result<(), LabError> {
        let h = &self.handoff;
        require(
            h.canonical_plan_sha256 == source.canonical_plan_sha256
                && now.canonical_plan_sha256 == source.canonical_plan_sha256,
            "GPU journal plan changed",
        )?;
        let x = a
            .sealed_publication_interval(
                &source.artifacts_journal_sha256,
                h.artifacts.publication_attempts,
                &now.artifacts_journal_sha256,
            )
            .map_err(storage)?;
        super::name_recovery::check_cut(&h.artifacts, x.0, &source.artifacts_journal_sha256)?;
        let x = p
            .sealed_publication_interval(
                &source.provider_journal_sha256,
                h.provider_private.publication_attempts,
                &now.provider_journal_sha256,
            )
            .map_err(storage)?;
        super::name_recovery::check_cut(&h.provider_private, x.0, &source.provider_journal_sha256)?;
        let x = l
            .sealed_publication_interval(
                &source.archive_journal_sha256,
                h.legacy_private.publication_attempts,
                &now.archive_journal_sha256,
            )
            .map_err(storage)?;
        super::name_recovery::check_cut(&h.legacy_private, x.0, &source.archive_journal_sha256)
    }
}

impl Store {
    pub fn open_olmo_gpu_activation_disk_clone(
        origin: PausedDiskEnrollment,
        enrollment: GpuActivationEnrollment,
        current: GpuDiskCheckpoint,
    ) -> Result<Self, LabError> {
        enrollment.documents()?;
        require(
            origin.cut.sequence == 1400
                && origin.cut.head == cpu::CLOSED
                && enrollment.selected_capture(),
            "incorrect original OLMo CPU handoff",
        )?;
        lab_core::validate_digest(&enrollment.handoff.head)?;
        lab_core::validate_digest(&enrollment.handoff.database_sha256)?;
        if current.database.tip.sequence == enrollment.handoff.sequence {
            require(
                current.database.tip.head == enrollment.handoff.head
                    && current.database.database_sha256 == enrollment.handoff.database_sha256,
                "initial GPU database differs",
            )?;
        }
        let mount = EnrolledMount::acquire(&origin)?;
        let workspace = enrollment.activation_document["capabilities"][0]["campaign"]
            ["workspace_id"]
            .as_str()
            .ok_or_else(|| storage("missing GPU workspace"))?;
        let workspace = sagrada_lab::sha256(workspace.as_bytes());
        let store = Self::open_replacement_on_mount(
            origin,
            mount,
            Some(current.database),
            Some((enrollment, GpuStorageCheckpoint { pins: current.journals, name_recovery: current.preparation_name_recovery })),
        )?;
        let scope = store
            .gpu_activation_gate
            .as_ref()
            .ok_or_else(|| storage("missing GPU activation gate"))?;
        let tip = store.info()?;
        let n = tip
            .sequence
            .checked_sub(scope.handoff.sequence)
            .ok_or_else(|| storage("incorrect GPU suffix"))?;
        scope.verify_scientific_lineage(&store.connection, &tip, n, true)?;
        store.verify_gpu_setup_artifacts(&workspace)?;
        Ok(store)
    }

    pub(super) fn verify_gpu_setup_artifacts(&self, workspace: &str) -> Result<(), LabError> {
        let setup = olmo_setup::current(&SqlReader(&self.connection))?
            .ok_or_else(|| storage("missing CPU allocation"))?;
        let app = self.olmo_import_app()?;
        let image = self.olmo_image_receipt(&setup.allocation.image_observation_id)?;
        require(
            app["workspace_id_sha256"] == workspace
                && app["app_id"] == setup.allocation.app_id
                && app["observation_id"] == setup.allocation.app_observation_id
                && image["image_id"] == setup.allocation.image_id,
            "GPU activation workspace, original app or image differs",
        )
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use lab_core::olmo;
    pub(in crate::replacement_storage) fn fixture(
        handoff: StorageCut,
        generation: &str,
    ) -> GpuActivationEnrollment {
        let hex = "1".repeat(64);
        let mut stages = serde_json::Map::new();
        for (role, (timeout, bill, money)) in olmo::ROLES.into_iter().zip([
            (300, 600, 1_728_000_000i64),
            (600, 900, 2_592_000_000),
            (1800, 2100, 6_048_000_000),
            (900, 1200, 3_456_000_000),
            (900, 1200, 3_456_000_000),
        ]) {
            stages.insert(role.label().into(),json!({"sender_release_sha256":hex,"deployment_sha256":hex,
                "timeout_seconds":timeout,"maximum_billable_seconds":bill,"reservation_nano_usd":money}));
        }
        let campaign = json!({"schema":"olmo-three-update-campaign/1","plan_sha256":olmo::PLAN,"workspace_id":"ac-generated",
            "asset_volume_id":"vo-a","scratch_volume_id":"vo-s","publication_volume_id":"vo-p","worker_release_sha256":olmo::WORKER,
            "worker_image_manifest_sha256":olmo::WORKER_IMAGE,"rate_evidence_sha256":"d50c2625ef901b9e91d29bf5724f7953ed88cdaeaeb815382baf8a10a1c48064","stages":stages});
        let mut doc = json!({"schema_version":7,"profile":act::OLMO_PROFILE,"provenance_profile":"fixed_linux_retirement_v1",
            "target_generation":generation,"budget_id":"legacy","capabilities":[{"kind":"olmo","capability_id":"olmo-three-updates",
                "target_enrollment_sha256":hex,"campaign":campaign}]});
        for k in [
            "handoff_id",
            "source_authority_sha256",
            "target_store_identity_sha256",
            "target_release_sha256",
            "retirement_plan_sha256",
            "retirement_receipt_sha256",
            "retirement_completion_sha256",
            "capture_manifest_sha256",
            "custody_index_sha256",
            "obligation_mapping_sha256",
            "enrollment_sha256",
            "verifier_sha256",
        ] {
            doc[k] = json!(hex);
        }
        let new = digest(&doc).unwrap();
        let p = json!({"schema_version":1,"profile":policy::PROFILE,"policy_id":format!("olmo-three-updates-{}",&new[..24]),
            "generation":generation,"activation_sha256":new,"release_sha256":hex,"host_enrollment_sha256":hex,"budget_id":"legacy",
            "authority_reference_sha256":hex,"capabilities":["olmo-three-updates"],"maximum_investigators":2,"maximum_cpu_jobs":2,
            "maximum_gpu_jobs":1});
        GpuActivationEnrollment {
            handoff,
            workspace_lineage: None,
            predecessor_activation_sha256: "2".repeat(64),
            predecessor_policy_id: "generated-prior".into(),
            activation_document: doc,
            policy_document: p,
        }
    }

    pub(in crate::replacement_storage) fn generated_handoff() -> StorageCut {
        let root = || RootCut {
            journal_sha256: "3".repeat(64),
            publication_attempts: 5,
            preparation_remaining_charge_bytes: 6,
            preparation_remaining_charge_names: 4,
        };
        StorageCut {
            schema: "olmo-stopped-publication-storage/1".into(),
            sequence: 1406,
            head: "4".repeat(64),
            database_sha256: "5".repeat(64),
            canonical_plan_sha256: "6".repeat(64),
            snapshot_sha256: Some("7".repeat(64)),
            artifacts: root(),
            provider_private: root(),
            legacy_private: root(),
        }
    }

    /// A generated selection with the production launcher/input pins and no private inputs.
    pub(in crate::replacement_storage) fn forward_fixture() -> GpuActivationEnrollment {
        let generation = olmo_setup::mount_layout::GENERATION;
        let mut e = fixture(generated_handoff(), generation);
        let pin = "a".repeat(64);
        let req = |hash: &str| json!({"guest_sha256":bound::GUEST_SHA,
            "request_sha256":hash.repeat(64),"request_bytes":16384});
        let release: bound::Release = serde_json::from_value(json!({
            "schema":"olmo-public-workspace-release/2","generation":generation,
            "budget_approval_sha256":pin,"marker_selection_sha256":pin,"marker_sha256s":[pin,"b".repeat(64)],
            "predecessor_sequence":1422,"predecessor_command_id":olmo_setup::marker_observation::OBSERVE_ID,
            "predecessor_head":pin,"predecessor_request_sha256":pin,"predecessor_observation_sha256":pin,
            "valid_from_unix_seconds":50,"valid_until_unix_seconds":100,
            "cpu":{"sender_sha256":pin,"input_sha256":bound::INPUT_SHA,"prepare":req("c"),"verify":req("d")}
        })).unwrap();
        e.handoff.sequence = 1426;
        e.workspace_lineage = Some(BoundWorkspaceLineage {
            schema:"olmo-gpu-bound-workspace-lineage/1".into(),release,readiness_sha256:pin.clone() });
        let c = &mut e.activation_document["capabilities"][0]["campaign"];
        c["schema"] = json!("olmo-three-update-campaign/2");
        c["workspace_readiness_sha256"] = json!(pin);
        let new = digest(&e.activation_document).unwrap();
        e.policy_document["policy_id"] = json!(format!("olmo-three-updates-{}", &new[..24]));
        e.policy_document["activation_sha256"] = json!(new);
        e
    }

    #[test]
    fn bound_enrollment_links_only_the_selected_cold_verification_and_generated_reason() {
        let mut e = forward_fixture();
        let (_, policy) = e.documents().unwrap();
        let l = e.workspace_lineage.as_ref().unwrap();
        let verify = bound::id(&l.release.sha256().unwrap(),"verify","observed");
        let scope = e.read_scope().unwrap();
        assert!(scope.receipt_ids.contains(&verify));
        assert!(!scope.receipt_ids.contains(CPU_WINDOW_CLOSE));
        let reason = e.reason_record(&policy.activation_sha256);
        assert_eq!(reason["workspace_readiness_sha256"], l.readiness_sha256);
        assert_eq!(reason["storage_verification_head"], e.handoff.head);
        let cut = StoreInfo {schema_version: SCHEMA_VERSION, generation: l.release.generation.clone(),
            sequence: e.handoff.sequence, head: e.handoff.head.clone()};
        let bytes = canonical_record_bytes(&reason).unwrap();
        e.validate_reason(&bytes, &cut).unwrap();
        assert!(e.validate_reason(&bytes,&StoreInfo {sequence: cut.sequence+3,..cut.clone()}).is_err());
        let mut wrong = e.clone();
        wrong.workspace_lineage.as_mut().unwrap().readiness_sha256 = "f".repeat(64);
        assert!(wrong.documents().is_err());
        wrong.workspace_lineage = None;
        assert!(wrong.documents().is_err());
        let mut legacy = fixture(generated_handoff(), &cut.generation);
        legacy.workspace_lineage = e.workspace_lineage.clone();
        assert!(legacy.documents().is_err());
        for sequence in [1422, 1425, 1429] {
            e.handoff.sequence = sequence;
            assert!(e.documents().is_err());
        }
    }

    #[test]
    fn permits_only_the_three_original_paused_envelopes_at_their_predecessor_heads() {
        let e = fixture(generated_handoff(), "generated");
        let (doc, p) = e.documents().unwrap();
        let mut tip = StoreInfo {
            schema_version: 1,
            generation: "generated".into(),
            sequence: e.handoff.sequence,
            head: e.handoff.head.clone(),
        };
        for (i, (phase, kind)) in PHASES.iter().enumerate() {
            let new = &p.activation_sha256;
            let mut keys: BTreeMap<_, _> = [
                "authority_handoff_current:active".into(),
                format!("authority_handoff:{}", doc.handoff_id),
                format!("authority_activation_current:{}", doc.handoff_id),
                "lab:control".into(),
                "budget:legacy".into(),
                "olmo_setup:original".into(),
                "operating_policy_current:active".into(),
            ]
            .into_iter()
            .map(|k| (k, 1))
            .collect();
            let payload = match i {
                0 => {
                    json!({"activation_id":e.predecessor_activation_sha256,"reason_sha256":digest(&e.reason_record(new)).unwrap()})
                }
                1 => {
                    keys.insert(format!("authority_activation:{new}"), 0);
                    json!({"activation_sha256":new})
                }
                _ => {
                    keys.insert(format!("operating_policy:{}", p.policy_id), 0);
                    keys.insert(format!("operating_policy:{}", e.predecessor_policy_id), 1);
                    e.policy_document.clone()
                }
            };
            let c = Envelope {
                schema_version: 2,
                command_id: format!("olmo-activation-{}-{phase}", &new[..24]),
                command_type: (*kind).into(),
                expected_head: Some(tip.head.clone()),
                preconditions: keys,
                payload,
            };
            e.check_next(&c, &tip).unwrap();
            let mut bad = c.clone();
            bad.preconditions.remove("budget:legacy");
            assert!(e.validate_command(&bad).is_err());
            let mut bad = c.clone();
            bad.expected_head = Some("a".repeat(64));
            assert!(e.check_next(&bad, &tip).is_err());
            let mut bad = c.clone();
            bad.payload["unexpected"] = json!(true);
            assert!(e.validate_command(&bad).is_err());
            tip.sequence += 1;
            tip.head = "9".repeat(64);
            assert!(e.check_next(&c, &tip).is_err());
        }
        let mut tampered = e.clone();
        tampered.policy_document["maximum_gpu_jobs"] = json!(2);
        assert!(tampered.documents().is_err());
    }

    #[test]
    fn stopped_science_projection_matches_each_phase_and_rejects_changed_inheritance() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(
            "CREATE TABLE entities(key TEXT PRIMARY KEY,kind TEXT,version INTEGER,data_json TEXT)",
        )
        .unwrap();
        let put = |key: &str, value: &Value| {
            let kind = key.split_once(':').unwrap().0;
            db.execute(
                "INSERT OR REPLACE INTO entities VALUES(?1,?2,1,?3)",
                rusqlite::params![key, kind, serde_json::to_string(value).unwrap()],
            )
            .unwrap();
        };
        let mut e = fixture(generated_handoff(), "generated");
        let prior_policy_key = format!("operating_policy:{}", e.predecessor_policy_id);
        let mut prior = e.activation_document.clone();
        prior["schema_version"] = json!(6);
        prior["profile"] = json!("generated-previous-profile");
        prior["capabilities"] = json!([]);
        e.predecessor_activation_sha256 = digest(&prior).unwrap();
        put(
            &format!("authority_activation:{}", e.predecessor_activation_sha256),
            &json!({"document":prior}),
        );
        let mut policy = e.policy_document.clone();
        policy["policy_id"] = json!(e.predecessor_policy_id);
        policy["activation_sha256"] = json!(e.predecessor_activation_sha256);
        policy["maximum_gpu_jobs"] = json!(0);
        put(&prior_policy_key, &policy);
        put("lab:control", &json!({"paused":true}));
        let sha = "a".repeat(64);
        let ledger = lab_accounting::new_first_execution(
            "generated".into(),
            "generated-first".into(),
            lab_accounting::Money::new(1).unwrap(),
        )
        .unwrap();
        let actions: Vec<_> = olmo_setup::STAGES
            .iter()
            .map(|step| {
                json!({
            "step":step,"consumption_command_id":"generated-action","selection_sha256":sha,
            "operator_result_sha256":sha,"unresolved_note":null,"sandbox_id":null,"task_id":null})
            })
            .collect();
        let setup = json!({"allocation":{"scope_sha256":olmo_setup::SCOPE,"generation":"generated",
            "budget_approval_sha256":sha,"image_observation_id":"generated-image-read","app_observation_id":"generated-app-read",
            "image_id":"im-generated","app_id":"ap-generated","valid_from_unix_seconds":1,"valid_until_unix_seconds":2},
            "activation_id":e.predecessor_activation_sha256,"volume_ids":{"assets":"vo-a","scratch":"vo-s","publication":"vo-p"},
            "actions":actions,"seed_recovery":{"consumption_command_id":"generated-seed","selection_sha256":sha,
                "empty_listing_sha256":sha,"operator_result_sha256":sha,"unresolved_note":null},
            "root_recovery":{"opening_head":sha,"prepare":actions[4],"ledger":ledger},"storage":ledger,"prepare":ledger,"verify":ledger});
        put(olmo_setup::KEY, &setup);
        let tip = StoreInfo {
            schema_version: 1,
            generation: "generated".into(),
            sequence: 1,
            head: sha,
        };
        let key = format!(
            "authority_activation_current:{}",
            e.activation_document["handoff_id"].as_str().unwrap()
        );
        for n in 0..=3 {
            let selected = if n < 2 {
                json!(e.predecessor_activation_sha256)
            } else {
                e.policy_document["activation_sha256"].clone()
            };
            let selected_policy = if n < 3 {
                json!(e.predecessor_policy_id)
            } else {
                e.policy_document["policy_id"].clone()
            };
            put(
                &key,
                &json!({"handoff_id":e.activation_document["handoff_id"],"active":n!=1,"activation_id":selected}),
            );
            put(
                "operating_policy_current:active",
                &json!({"policy_id":selected_policy}),
            );
            e.verify_scientific_lineage(&db, &tip, n, true).unwrap();
        }
        let mut incomplete = setup.clone();
        incomplete["actions"][5]["operator_result_sha256"] = Value::Null;
        put(olmo_setup::KEY, &incomplete);
        assert!(e.verify_scientific_lineage(&db, &tip, 3, true).is_err());
        put(olmo_setup::KEY, &setup);
        policy["maximum_cpu_jobs"] = json!(4);
        put(&prior_policy_key, &policy);
        assert!(e.verify_scientific_lineage(&db, &tip, 3, true).is_err());
    }
}
