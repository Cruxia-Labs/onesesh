//! Recognize the public originals prepared by the scientific role-input builder.
//! Dynamic reader material is bound to the verified writer's retained native result.
use super::*;
use lab_core::execution::{ResourceClass, ScopeDocument};
use std::collections::BTreeSet;

const LIMIT: usize = 1 << 20;
const DISK_BYTES: u64 = 40 << 30;
const DRIVER: &str = "0b6c25250830348c3d5f15831dcfc7932d3775959f6058d88a54ebbf850cd58f";
const SUPERVISOR: &str = "381591069624ecfe11bb44e9b1cbaef88d5e49aeeccea4f45745e822ac612f27";

#[derive(PartialEq, Eq)]
enum Material {
    Fixed,
    WriterEnrollment,
    ReaderRequest(Role),
    ReaderRelease(Role),
    WriterResult,
}

impl GpuCampaignGate {
    fn writer_result(&self, db: &Connection) -> Result<olmo::Readback, LabError> {
        let key = format!("olmo_stage_readback:{}-writer", self.campaign_sha);
        let entity =
            read_entity(db, &key)?.ok_or_else(|| storage("original writer result unavailable"))?;
        let rb: olmo::Readback = serde_json::from_value(entity.data).map_err(storage)?;
        let ids = &self.roles[&Role::Writer];
        require(
            rb.stage.role == Role::Writer
                && rb.stage.activation_id == self.activation
                && rb.stage.campaign_sha256 == self.campaign_sha
                && rb.stage.execution_id == ids.execution
                && rb.stage.attempt_id == ids.attempt
                && rb.stage.worker_id == ids.worker
                && rb.stage.consumption_command_id == ids.start
                && rb.stage.request_sha256 == olmo::WRITER
                && rb.result.size_bytes > 0
                && rb.result.size_bytes <= LIMIT as u64,
            "different writer result",
        )?;
        Ok(rb)
    }

    fn reader_release(
        &self,
        role: Role,
        sources: &Value,
        runtime: &Value,
    ) -> Result<Value, LabError> {
        let label = match role {
            Role::ReadUpdate2 => "boundary2",
            Role::ReadUpdate3 => "final3",
            _ => return Err(storage("invalid reader role")),
        };
        let n =
            canonical_record_bytes(&json!({"schema":"language-reader-command/1","label":label,
            "producer_report_sha256":"0".repeat(64)}))?
            .len();
        let stage = &self.campaign.stages[&role];
        Ok(
            json!({"schema":"language-remote-release/1","release_id":format!("olmo-alpha-{}",role.label()),
            "image":format!("005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker@sha256:{}",olmo::WORKER_IMAGE),
            "backend":"olmo_lifecycle_v1","route":"pinned_pretrained","runtime_sha256":runtime,"source_sha256":sources,
            "operations":["read_checkpoint"],"resource":"gpu","caps":{"cpu":4,"memory_mib":98304,
            "timeout_seconds":stage.timeout_seconds,"max_cost_nano_usd":stage.reservation_nano_usd,
            "scratch_bytes":DISK_BYTES,"checkpoint_bytes":DISK_BYTES,"command_bytes":n,"receipt_bytes":LIMIT}}),
        )
    }

    fn material(
        &self,
        db: &Connection,
        objects: &ArtifactStore,
        sha: &str,
        raw: &[u8],
    ) -> Result<Material, LabError> {
        require(
            !raw.is_empty() && raw.len() <= LIMIT && hash(raw) == sha,
            "GPU grant bytes differ",
        )?;
        if [
            olmo::PLAN,
            olmo::WRITER,
            olmo::PARENT,
            olmo::PROBE,
            crate::olmo_workload_roles::CACHE,
            lab_core::olmo_setup_effect::MANIFEST_SHA,
            &self.campaign.stages[&Role::Inspector].deployment_sha256,
            &self.campaign.stages[&Role::Parent].deployment_sha256,
        ]
        .contains(&sha)
        {
            return Ok(Material::Fixed);
        }
        let v = crate::olmo_workload_roles::parse(raw)?;
        let verified_paths = |role| crate::olmo_recovery_selection::paths(&SqlReader(db),&self.campaign,role);
        if v["schema"] == "language-writer-enrollment/1" {
            let pt=verified_paths(Role::Writer)?;
            crate::olmo_workload_roles::writer(&v)?;
            require(
                v["asset_root"] == "/assets/olmo"
                    && v["scratch_root"] == pt.as_ref().map_or("/scratch/olmo", |p|p.scratch_writer_root.as_str())
                    && v["publication_root"] == pt.as_ref().map_or("/published/olmo", |p|p.publication_root.as_str())
                    && v["volume"] == self.campaign.publication_volume_id
                    && v["max_checkpoint_bytes"] == DISK_BYTES,
                "wrong writer volume or bounds",
            )?;
            return Ok(Material::WriterEnrollment);
        }
        let writer = self.writer_result(db)?;
        if sha == writer.result.sha256 {
            require(
                raw.len() as u64 == writer.result.size_bytes,
                "wrong retained writer size",
            )?;
            return Ok(Material::WriterResult);
        }
        let original = objects.read(&writer.result.sha256).map_err(storage)?;
        require(
            original.len() as u64 == writer.result.size_bytes,
            "writer bytes differ",
        )?;
        let data = crate::olmo_workload_roles::parse(&original)?;
        let ctx = &data["checkpoint_handoff"]["context"];
        let runtime = &ctx["runtime_sha256"];
        lab_core::validate_digest(runtime.as_str().unwrap_or(""))?;
        if v["schema"] == "language-remote-release/1" {
            let sources = &v["source_sha256"];
            require(
                record_hash(sources)? == DRIVER,
                "incorrect reader release sources",
            )?;
            for role in [Role::ReadUpdate2, Role::ReadUpdate3] {
                if self.reader_release(role, sources, runtime)? == v {
                    return Ok(Material::ReaderRelease(role));
                }
            }
        } else if v["schema"] == "language-checkpoint-reader/1" {
            let mut sources = v["source_sha256"]
                .as_object()
                .ok_or_else(|| storage("missing reader source set"))?
                .clone();
            sources.insert("language_reader_supervisor.py".into(), json!(SUPERVISOR));
            // The existing verifier checks the source subset, workbook, reference, tensor and runtime.
            let release =
                self.reader_release(Role::ReadUpdate2, &Value::Object(sources), runtime)?;
            let pt=verified_paths(Role::ReadUpdate2)?;
            let role = crate::olmo_workload_roles::reader_at(&v, &original, &release,pt.as_ref().map(|p|p.reader_publication_root.as_str()))?;
            let ids = &self.roles[&role];
            let writer = &self.roles[&Role::Writer];
            let expected_read_path = format!(
                "/scratch/olmo/{}/{}/materialized",
                ids.execution, ids.attempt
            );
            let label = if role == Role::ReadUpdate2 {
                "boundary2"
            } else {
                "final3"
            };
            let reference = data["checkpoint_handoff"]["published"][label]["reference_id"]
                .as_str()
                .ok_or_else(|| storage("missing checkpoint reference"))?;
            let expected_write_path = format!(
                "/published/olmo/{}/{}/{}",
                writer.execution, writer.attempt, reference
            );
            let expected_write_path=pt.as_ref().map(|p|format!("{}/{}",p.reader_publication_root,reference)).unwrap_or(expected_write_path);
            require(
                ctx["attempt_id"] == writer.attempt
                    && ctx["execution_id"] == writer.execution
                    && ctx["volume"] == self.campaign.publication_volume_id
                    && v["publication_root"] == expected_write_path
                    && v["asset_root"] == "/assets/olmo"
                    && v["materialized_root"] == expected_read_path
                    && v["max_total_bytes"] == DISK_BYTES,
                "reader did not select the campaign's own checkpoint",
            )?;
            return Ok(Material::ReaderRequest(role));
        }
        Err(storage("artifact outside the fixed OLMo research inputs"))
    }

    pub(super) fn check_scope(
        &self,
        db: &Connection,
        objects: &ArtifactStore,
        raw: &[u8],
        scope_id: Option<&str>,
    ) -> Result<(), LabError> {
        let doc: ScopeDocument = serde_json::from_slice(raw).map_err(storage)?;
        require(
            doc.schema_version == 1
                && doc.investigation_id == self.investigation
                && doc.plan_sha256 == olmo::PLAN
                && doc.budget_id == "legacy"
                && doc.entries.len() == 1
                && canonical_record_bytes(&serde_json::to_value(&doc).map_err(storage)?)? == raw,
            "invalid campaign scope document",
        )?;
        let entry = &doc.entries[0];
        require(
            entry.resource_class == ResourceClass::Gpu
                && entry.source_model_id.is_none()
                && entry.remote_tiny_transport.is_none()
                && entry.grant_ids.len() <= 6
                && entry.grant_ids.windows(2).all(|p| p[0] < p[1]),
            "invalid scope grants or resource class",
        )?;
        let spec = entry.specification_sha256.as_str();
        let ins = entry.instrument_sha256.as_str();
        let req = entry.request_sha256.as_str();
        for pin in [spec, ins, req] {
            lab_core::validate_digest(pin)?;
        }
        let role = match req {
            olmo::PROBE if spec == req => Role::Inspector,
            olmo::PARENT if spec == req => Role::Parent,
            olmo::WRITER if spec == olmo::PLAN => Role::Writer,
            _ if spec == req => {
                match self.material(db, objects, req, &objects.read(req).map_err(storage)?)? {
                    Material::ReaderRequest(r) => r,
                    _ => return Err(storage("scope lacks a selected reader request")),
                }
            }
            _ => return Err(storage("different OLMo scope request")),
        };
        let stage = &self.campaign.stages[&role];
        require(
            scope_id.is_none_or(|sid| sid == self.roles[&role].scope)
                && entry.maximum_reservation_nano_usd == stage.reservation_nano_usd,
            "incorrect role identity or reservation",
        )?;
        let mut pins = BTreeSet::from([spec, ins, req]);
        let writer_pin;
        if matches!(role, Role::Inspector | Role::Parent | Role::Writer) {
            pins.extend([
                olmo::PLAN,
                olmo::WRITER,
                crate::olmo_workload_roles::CACHE,
                lab_core::olmo_setup_effect::MANIFEST_SHA,
            ]);
            if role == Role::Writer {
                require(
                    self.material(db, objects, ins, &objects.read(ins).map_err(storage)?)?
                        == Material::WriterEnrollment,
                    "invalid writer instrument",
                )?;
            } else {
                require(
                    ins == stage.deployment_sha256,
                    "incorrect deployed instrument",
                )?;
            }
        } else {
            require(
                self.material(db, objects, ins, &objects.read(ins).map_err(storage)?)?
                    == Material::ReaderRelease(role),
                "incorrect reader instrument",
            )?;
            writer_pin = self.writer_result(db)?.result.sha256;
            pins.insert(&writer_pin);
        }
        let grants = pins
            .iter()
            .map(|p| format!("{}-g-{p}", self.investigation))
            .collect::<Vec<_>>();
        require(
            entry.grant_ids == grants,
            "scope changes the scientific evidence grants",
        )
    }

    pub(super) fn check_upload(
        &self,
        db: &Connection,
        objects: &ArtifactStore,
        sha: &str,
        bytes: &[u8],
    ) -> Result<(), LabError> {
        require(
            !bytes.is_empty() && bytes.len() <= LIMIT && hash(bytes) == sha,
            "invalid campaign upload identity or size",
        )?;
        if serde_json::from_slice::<Value>(bytes)
            .is_ok_and(|v| v.get("entries").is_some() && v.get("investigation_id").is_some())
        {
            self.check_scope(db, objects, bytes, None)
        } else {
            self.material(db, objects, sha, bytes).map(|_| ())
        }
    }

    pub(super) fn check_admission_object(
        &self,
        db: &Connection,
        objects: &ArtifactStore,
        c: &Envelope,
    ) -> Result<(), LabError> {
        if c.command_type == "science.grant" {
            let h = c.payload["artifact_sha256"]
                .as_str()
                .ok_or_else(|| storage("missing campaign artifact"))?;
            self.material(db, objects, h, &objects.read(h).map_err(storage)?)
                .map(|_| ())
        } else {
            let h = c.payload["scope_sha256"]
                .as_str()
                .ok_or_else(|| storage("missing campaign scope"))?;
            self.check_scope(
                db,
                objects,
                &objects.read(h).map_err(storage)?,
                c.payload["scope_id"].as_str(),
            )
        }
    }
}
