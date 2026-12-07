//! One independently selected app, pull-only registry secret and immutable image import.
//! The physical sender reopens the same gate, completed publication and original ordered SDK ACKs.
use crate::{
    activation as a, admin_registry as ar, execution as ex, operating_policy,
    reserved_paid as paid, *,
};

pub const PROFILE: &str = "fixed_olmo_import_policy_selection_v1";
pub const DIRECTIVE: &str = "d80b92c49b58a878414da8fd4ac9e81cb11f969c3b7f197e36e6f195c9b35958";
const PREFIX: &str = "olmo-import-d80b92c49b58a878414da8fd";
const WORKSPACE: &str = "1cfc6fc14f3c9d3096b3fb9eae6bb3ed6781c4c4fdf7c7c5f98aa11f53c277b7";
const BASELINE: &str = "7e29cd87818978dffd9d2a0eb6232862bcb1a6afbe78a607accfda794c0e8067";
const DOMAIN: &str = "005535963664.dkr.ecr.us-east-2.amazonaws.com";
const REPOSITORY: &str = "005535963664.dkr.ecr.us-east-2.amazonaws.com/research-lab-alpha-worker@sha256:8839d8a3297580f5c30801690ba701256e8fed2b7198eb6016b4ff1466ece69d";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Publication {
    pub observation_id: String,
    pub publication_receipt_sha256: String,
    pub committed_sequence: u64,
    pub manifest_sha256: String,
    pub push_credential_sha256: String,
    pub final_http_date: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Eligibility {
    pub profile: String,
    pub publication_attempt_id: String,
    pub publication: Publication,
    pub joint_budget_binding_sha256: String,
    pub baseline_policy_sha256: String,
    pub restored_original_sha256: String,
    pub restored_unix_seconds: u64,
    pub issued_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
    pub holder_sha256: String,
    pub registry_credential_sha256: String,
    pub credential_enrollment_sha256: String,
    pub principal_sha256: String,
    pub workspace_id_sha256: String,
    pub billing_attribution_sha256: String,
    pub import_reserve_nano_usd: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub schema_version: u32,
    pub profile: String,
    pub policy_id: String,
    pub policy_sha256: String,
    pub policy_current_version: u64,
    pub activation_id: String,
    pub activation_current_version: u64,
    pub enrollment_id: String,
    pub eligibility: Eligibility,
    pub declaration: paid::Declaration,
}

pub fn is_scope(id: &str) -> bool {
    ["app", "secret", "image"]
        .iter()
        .any(|op| id == format!("{PREFIX}-{op}-scope"))
}

pub(crate) fn present<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Selection>, D::Error> {
    Selection::deserialize(input).map(Some)
}

fn stage(op: paid::Operation) -> (&'static str, i64) {
    match op {
        paid::Operation::AppCreate => ("app", 10_000_000),
        paid::Operation::RegistrySecretEnroll => ("secret", 10_000_000),
        paid::Operation::ImageBuildImport => ("image", 2_980_000_000),
    }
}

impl Selection {
    pub fn execution(&self) -> String {
        let label = match &self.declaration {
            paid::Declaration::AppCreate { .. } => "app",
            paid::Declaration::RegistrySecretEnroll { .. } => "secret",
            paid::Declaration::ImageBuildImport { .. } => "image",
        };
        format!("{PREFIX}-{label}")
    }

    pub(crate) fn check_worker(
        &self,
        execution: &str,
        attempt: &str,
        worker: &str,
    ) -> Result<(), LabError> {
        let original = self.execution();
        if execution != original
            || attempt != format!("{original}-attempt")
            || worker != format!("{PREFIX}-supervisor")
        {
            return Err(conflict(
                "selected import requires original worker and attempt",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_scope(
        &self,
        c: &Envelope,
        scope: &ex::ScopeDocument,
        id: &str,
    ) -> Result<(), LabError> {
        validate_id(&self.policy_id)?;
        validate_digest(&self.enrollment_id)?;
        for k in [
            "operating_policy_current:active".into(),
            key("operating_policy", &self.policy_id),
            key("reserved_paid_enrollment", &self.enrollment_id),
            ar::original_observation_key(&self.eligibility.publication_attempt_id)?,
        ] {
            require_precondition(c, &k)?;
        }
        let exec = self.execution();
        let [e] = scope.entries.as_slice() else {
            return Err(conflict("import requires exactly one granted effect"));
        };
        let grants = ["spec", "instrument", "request"].map(|n| format!("{exec}-{n}"));
        if c.command_type != "execution.scope_admit"
            || c.command_id != format!("{exec}-scope")
            || scope.investigation_id != format!("{PREFIX}-bookkeeping")
            || scope.plan_sha256 != DIRECTIVE
            || scope.budget_id != "legacy"
            || id != format!("{exec}-scope")
            || e.grant_ids.as_slice() != grants
            || e.source_model_id.is_some()
            || e.remote_tiny_transport.is_some()
        {
            return Err(conflict(
                "import selection differs from the single approved scope",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_effect(
        &self,
        r: &impl StateReader,
        e: &a::EffectBinding,
    ) -> Result<a::ActiveBinding, LabError> {
        let a::Effect::Provisioning {
            instrument: i,
            request_bytes,
        } = &e.effect
        else {
            return Err(conflict(
                "image-import selection requires its provisioning instrument",
            ));
        };
        let policy = operating_policy::current(r)?
            .ok_or_else(|| conflict("import requires a current policy"))?;
        let pointer = required(r, "operating_policy_current:active")?;
        let (_, enrolled) = paid::data(r, &self.enrollment_id)?;
        self.check_documents(&policy, pointer.version, &enrolled, e, i, *request_bytes)?;
        let g = &self.eligibility;
        let published = ar::observation(r, &g.publication.observation_id)?;
        ar::check_publication_lineage(r, &g.publication_attempt_id, &published)?;
        if published.receipt.sha256 != g.publication.publication_receipt_sha256
            || read(r, &key("reserved_paid_revocation", &self.enrollment_id))?.is_some()
        {
            return Err(conflict(
                "original published OCI observation or selected enrollment differs",
            ));
        }
        paid::provisioning_activation(r, e, i, *request_bytes)
    }

    fn check_documents(
        &self,
        p: &operating_policy::Document,
        version: u64,
        row: &paid::EnrollmentData,
        e: &a::EffectBinding,
        i: &paid::Instrument,
        request_bytes: u64,
    ) -> Result<(), LabError> {
        let d = &row.document;
        let g = &self.eligibility;
        let (label, amount) = stage(i.purpose.operation);
        let request = paid::Request {
            schema_version: 1,
            declaration: self.declaration.clone(),
        };
        let raw = canonical_record_bytes(&to_value(&request)?)?;
        paid::validate_request(i, &raw)?;
        for h in [
            &g.publication.publication_receipt_sha256,
            &g.publication.push_credential_sha256,
            &g.restored_original_sha256,
            &g.holder_sha256,
            &g.registry_credential_sha256,
            &g.credential_enrollment_sha256,
            &g.principal_sha256,
            &g.billing_attribution_sha256,
        ] {
            validate_digest(h)?;
        }
        let bounded_reads = match i.purpose.operation {
            paid::Operation::ImageBuildImport => d.image_read_allowance.as_ref().is_some_and(|v| {
                v.maximum_reads == 8
                    && v.maximum_response_bytes == 16 << 20
                    && v.aggregate_response_bytes == 128 << 20
                    && v.maximum_timeout_seconds == 60
            }),
            _ => d.image_read_allowance.is_none(),
        };
        if self.schema_version != 1
            || self.profile != PROFILE
            || self.policy_id != p.policy_id
            || self.policy_sha256 != paid::digest(p)?
            || self.policy_current_version != version
            || version == 0
            || self.activation_id != p.activation_sha256
            || self.activation_id != d.activation_id
            || self.activation_current_version != d.activation_current_version
            || self.enrollment_id != row.enrollment_id
            || self.enrollment_id != i.purpose.enrollment_id
            || row.producer_profile != paid::SOURCE
            || d.generation != p.generation
            || d.budget_id != "legacy"
            || p.budget_id != d.budget_id
            || format!(
                "{:x}",
                sha2::Sha256::digest(i.purpose.workspace_id.as_bytes())
            ) != WORKSPACE
            || i.purpose.account_reference != format!("modal-workspace-{}", i.purpose.workspace_id)
            || g.profile != "fixed_olmo_modal_import_eligibility_v2"
            || g.workspace_id_sha256 != WORKSPACE
            || g.joint_budget_binding_sha256 != DIRECTIVE
            || g.import_reserve_nano_usd != 3_000_000_000
            || g.baseline_policy_sha256 != BASELINE
            || g.registry_credential_sha256 == g.publication.push_credential_sha256
            || g.publication.manifest_sha256 != crate::olmo::WORKER_IMAGE
            || g.publication.committed_sequence == 0
            || g.publication.final_http_date.is_empty()
            || g.publication.final_http_date.len() > 128
            || !(g.restored_unix_seconds < g.issued_unix_seconds
                && g.issued_unix_seconds <= d.valid_from_unix_seconds
                && d.valid_from_unix_seconds < d.valid_until_unix_seconds
                && d.valid_until_unix_seconds <= g.valid_until_unix_seconds)
            || d.maximum_reservation_nano_usd.get() != amount
            || d.aggregate_reservation_nano_usd != d.maximum_reservation_nano_usd
            || e.reservation_nano_usd != d.maximum_reservation_nano_usd
            || d.maximum_timeout_seconds != 60
            || d.maximum_request_bytes != 512 * 1024
            || d.maximum_response_bytes != Some(1 << 20)
            || !bounded_reads
            || e.instrument_sha256 != paid::digest(i)?
            || e.request_sha256 != paid::digest(&request)?
            || i.purpose.declaration_sha256 != paid::digest(&self.declaration)?
            || request_bytes != raw.len() as u64
            || self.execution() != format!("{PREFIX}-{label}")
        {
            return Err(conflict(
                "fixed OLMo import policy, original, or financial bounds differ",
            ));
        }
        match &self.declaration {
            paid::Declaration::AppCreate {
                app_name,
                environment_name,
            } if app_name == "research-lab-olmo-alpha-import-v1" && environment_name == "main" => {
                Ok(())
            }
            paid::Declaration::RegistrySecretEnroll {
                registry_domain,
                principal_sha256,
                credential_enrollment_sha256,
                expires_unix_seconds,
                ..
            } if registry_domain == DOMAIN
                && principal_sha256 == &g.principal_sha256
                && credential_enrollment_sha256 == &g.credential_enrollment_sha256
                && *expires_unix_seconds >= g.valid_until_unix_seconds =>
            {
                Ok(())
            }
            paid::Declaration::ImageBuildImport {
                source: paid::ImageSource::Registry { repository_digest },
                registry_secret_enrollment_sha256: Some(_),
                ..
            } if repository_digest == REPOSITORY => Ok(()),
            _ => Err(conflict(
                "unsupported imported app, credential or digest-only image",
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    // Generated by the shipped Python stage constructor and successor selection renderer.
    #[derive(Deserialize)]
    struct Case {
        policy: operating_policy::Document,
        selection: Selection,
        enrollment: paid::EnrollmentDocument,
        instrument: paid::Instrument,
        scope: ex::ScopeDocument,
        keys: Vec<String>,
    }

    #[test]
    fn original_three_operator_scopes_require_exact_policy_publication_declaration_and_bound() {
        let cases: Vec<Case> = serde_json::from_str(include_str!(
            "../tests/fixtures/olmo_selected_import_v1.json"
        ))
        .unwrap();
        assert_eq!(cases.len(), 3);
        let mut total = 0;
        for c in cases {
            let s = c.selection;
            let entry = &c.scope.entries[0];
            let request = paid::Request {
                schema_version: 1,
                declaration: s.declaration.clone(),
            };
            let bytes = canonical_record_bytes(&to_value(&request).unwrap())
                .unwrap()
                .len() as u64;
            let effect = a::EffectBinding {
                specification_sha256: entry.specification_sha256.clone(),
                instrument_sha256: entry.instrument_sha256.clone(),
                request_sha256: entry.request_sha256.clone(),
                resource_class: ex::ResourceClass::Cpu,
                reservation_nano_usd: entry.maximum_reservation_nano_usd,
                effect: a::Effect::Provisioning {
                    instrument: c.instrument.clone(),
                    request_bytes: bytes,
                },
            };
            let id = s.execution();
            let row = paid::EnrollmentData {
                enrollment_id: paid::digest(&c.enrollment).unwrap(),
                document: c.enrollment,
                producer_profile: paid::SOURCE.into(),
                origin: remote::ObjectRef {
                    sha256: "a".repeat(64),
                    size_bytes: 12,
                },
                legacy_finality_established: false,
            };
            let check = |s: &Selection, v: u64| {
                s.check_documents(&c.policy, v, &row, &effect, &c.instrument, bytes)
            };
            check(&s, 3).unwrap();
            let scope = format!("{id}-scope");
            let mut env = Envelope {
                schema_version: 2,
                command_id: scope.clone(),
                command_type: "execution.scope_admit".into(),
                expected_head: None,
                preconditions: c.keys.into_iter().map(|k| (k, 1)).collect(),
                payload: json!({}),
            };
            s.check_scope(&env, &c.scope, &scope).unwrap();
            s.check_worker(
                &id,
                &format!("{id}-attempt"),
                &format!("{PREFIX}-supervisor"),
            )
            .unwrap();
            assert!(s
                .check_worker(&id, &format!("{id}-attempt"), "another-worker")
                .is_err());
            assert!(check(&s, 4).is_err());
            let mut wrong = s.clone();
            wrong.eligibility.baseline_policy_sha256 = "0".repeat(64);
            assert!(check(&wrong, 3).is_err());
            let mut wrong = s.clone();
            wrong.eligibility.registry_credential_sha256 =
                wrong.eligibility.publication.push_credential_sha256.clone();
            assert!(check(&wrong, 3).is_err());
            let mut wrong = s.clone();
            wrong.eligibility.publication.manifest_sha256 = "1".repeat(64);
            assert!(check(&wrong, 3).is_err());
            let mut wrong = s.clone();
            wrong.eligibility.import_reserve_nano_usd += 1;
            assert!(check(&wrong, 3).is_err());
            env.preconditions.remove("operating_policy_current:active");
            assert!(s.check_scope(&env, &c.scope, &scope).is_err());
            total += entry.maximum_reservation_nano_usd.get();
        }
        assert_eq!(total, 3_000_000_000);
    }
}
