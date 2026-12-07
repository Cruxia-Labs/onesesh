//! One fixed administrative publication alongside an installed scientific policy.
use crate::{activation as a, admin_registry as ar, operating_policy, reserved_paid as paid, *};

pub const PROFILE: &str = "fixed_olmo_oci_policy_selection_v1";
pub const CORRECTED_PROFILE: &str = "fixed_olmo_oci_corrected_policy_selection_v2";
pub const CORRECTED_DIRECTIVE: &str =
    "d56b5e8160e44c7acc1b3fe3d29a2f84040d8c6488d233e6d7605c160ffd7724";
pub const CORRECTED_OWNER: &str = "olmo-publication-8839d8a32975-correction1";
pub const ORIGINAL_ATTEMPT: &str =
    "oci-e97e40827aef4e593791c917370174ea0281a8e4170e3603d11828adfb07ab6f-attempt";
pub const ORIGINAL_OBSERVATION: &str = "registry-native-d8b9808453e16b5c9000055f934a90f4";
pub const RETIRED_OBSERVATION: &str = "registry-retired-d8b9808453e16b5c9000055f934a90f4";
pub const ORIGINAL_TARGET_SEMANTIC: &str =
    "e97e40827aef4e593791c917370174ea0281a8e4170e3603d11828adfb07ab6f";
pub(crate) const LEGACY_SENDER: &str =
    "e9f0b458da2834409d9c97ae8e36909539ed84f3094aab5b91b054bbf6035522";
pub(crate) const CORRECTED_SENDER: &str =
    "e09fcd557d7c73d54240187f911c671a162d575bae46e49b6568647719c9bdff";
pub(crate) const DIRECTIVE: &str =
    "d80b92c49b58a878414da8fd4ac9e81cb11f969c3b7f197e36e6f195c9b35958";
const INDEX: &str = "sha256:ff4877d382d3ddeffdca862ae5770ad52285aae753ec2ab00e4bae5e7120e3d5";
const CONFIG: &str = "sha256:4e11787a4789f0af56c4689fc9773b8780b5dbec1207af561621155d796ee1f7";
const ARCHIVE: &str = "82412723694d96fc159b0a7baa43b4bb5d674625c7c8daff925d2f82d0b2c3e8";

pub fn corrected_id(target_semantic: &str) -> Result<String, LabError> {
    if target_semantic != ORIGINAL_TARGET_SEMANTIC {
        return Err(conflict(
            "corrected publication requires its original target",
        ));
    }
    paid::digest(
        &json!({"profile":"admin_registry_oci_corrected_execution_v1",
        "target_semantic_sha256":target_semantic,"original_observation_id":ORIGINAL_OBSERVATION}),
    )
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
    pub directive_sha256: String,
}

pub(crate) fn present<'de, D: Deserializer<'de>>(input: D) -> Result<Option<Selection>, D::Error> {
    Selection::deserialize(input).map(Some)
}

impl Selection {
    pub(crate) fn corrected(&self) -> bool {
        self.schema_version == 2 && self.profile == CORRECTED_PROFILE
    }

    pub(crate) fn run_id(&self, specification: &str) -> Result<String, LabError> {
        let target = ar::semantic_sha256(specification)?;
        if self.corrected() {
            corrected_id(&target)
        } else {
            Ok(target)
        }
    }
    pub(crate) fn check_actors(
        semantic: &str,
        execution: &str,
        attempt: &str,
        worker: Option<&str>,
    ) -> Result<(), LabError> {
        let base = format!("oci-{semantic}");
        if execution != format!("{base}-execution")
            || attempt != format!("{base}-attempt")
            || worker.is_some_and(|id| id != format!("{base}-sender"))
        {
            return Err(conflict(
                "selected publication execution, attempt or sender differs",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_scope(
        &self,
        command: &Envelope,
        scope_id: &str,
        enrollment: &paid::EnrollmentData,
        owner: &ar::OwnerData,
        effect: &a::EffectBinding,
    ) -> Result<(), LabError> {
        validate_id(&self.policy_id)?;
        for k in [
            "operating_policy_current:active".to_owned(),
            key("operating_policy", &self.policy_id),
        ] {
            require_precondition(command, &k)?;
        }
        let semantic = self.run_id(&effect.specification_sha256)?;
        if scope_id != format!("oci-{semantic}-scope")
            || command.command_type != "admin_registry.scope_admit"
            || self.enrollment_id != enrollment.enrollment_id
            || owner.producer_profile != ar::SOURCE
            || owner.generation != enrollment.document.generation
            || owner.implementation_directive.sha256 != self.directive_sha256
        {
            return Err(conflict(
                "selected administrative scope differs from original owner or enrollment",
            ));
        }
        Ok(())
    }

    pub(crate) fn check_effect(
        &self,
        reader: &impl StateReader,
        effect: &a::EffectBinding,
    ) -> Result<a::ActiveBinding, LabError> {
        let a::Effect::AdminRegistry {
            instrument,
            request_bytes,
        } = &effect.effect
        else {
            return Err(conflict(
                "publication selection requires an administrative registry effect",
            ));
        };
        validate_digest(&self.enrollment_id)?;
        let (_, d) = paid::data(reader, &self.enrollment_id)?;
        let policy = operating_policy::current(reader)?
            .ok_or_else(|| conflict("selected publication operating policy is absent"))?;
        let pointer = required(reader, "operating_policy_current:active")?;
        self.check_documents(&policy, pointer.version, &d, instrument)?;
        if self.corrected() {
            ar::check_retired_original(reader, instrument)?;
        }
        if read(reader, &key("reserved_paid_revocation", &d.enrollment_id))?.is_some() {
            return Err(conflict("selected publication enrollment has been revoked"));
        }
        // Match the *exact* granted instrument and request, not merely their stable target.
        let request = ar::Request {
            schema_version: 2,
            declaration: instrument.purpose.declaration.clone(),
        };
        if effect.instrument_sha256 != paid::digest(instrument)?
            || effect.request_sha256 != paid::digest(&request)?
            || *request_bytes != canonical_record_bytes(&to_value(&request)?)?.len() as u64
        {
            return Err(conflict(
                "selected publication instrument or request differs",
            ));
        }
        // Reuse the administrative activation, including the full paid-enrollment match,
        // current activation pointer, canonical specification and resource/amount limits.
        ar::activation(reader, effect, instrument, *request_bytes)
    }

    pub(crate) fn check_documents(
        &self,
        policy: &operating_policy::Document,
        policy_version: u64,
        d: &paid::EnrollmentData,
        instrument: &ar::Instrument,
    ) -> Result<(), LabError> {
        let doc = &d.document;
        let declaration = &instrument.purpose.declaration;
        let target = &declaration.target;
        let (directive, bytes, owner) = if self.corrected() {
            if declaration.sender_source_sha256 != CORRECTED_SENDER {
                return Err(conflict(
                    "corrected publication sender differs from approved source",
                ));
            }
            (CORRECTED_DIRECTIVE, 1083, CORRECTED_OWNER)
        } else {
            if self.schema_version != 1
                || self.profile != PROFILE
                || declaration.sender_source_sha256 == CORRECTED_SENDER
            {
                return Err(conflict("selected publication policy profile differs"));
            }
            (DIRECTIVE, 733, "olmo-publication-8839d8a32975")
        };
        if self.policy_id != policy.policy_id
            || self.policy_sha256 != paid::digest(policy)?
            || self.policy_current_version != policy_version
            || policy_version == 0
            || self.activation_id != policy.activation_sha256
            || self.activation_id != doc.activation_id
            || self.activation_current_version != doc.activation_current_version
            || self.directive_sha256 != directive
            || self.enrollment_id != d.enrollment_id
            || instrument.purpose.enrollment_id != d.enrollment_id
            || d.producer_profile != ar::SOURCE
            || policy.generation != doc.generation
            || policy.budget_id != doc.budget_id
            || doc.budget_id != "legacy"
            || doc.maximum_reservation_nano_usd.get() != 2_000_000_000
            || doc.aggregate_reservation_nano_usd != doc.maximum_reservation_nano_usd
            || doc.maximum_request_bytes > 262_144
            || doc.maximum_response_bytes.is_none_or(|n| n > 4 << 20)
            || doc.maximum_timeout_seconds > 3_600
            || doc
                .valid_until_unix_seconds
                .checked_sub(doc.valid_from_unix_seconds)
                .is_none_or(|n| n == 0 || n > 86_400)
            || doc.image_read_allowance.as_ref().is_some_and(|r| {
                r.maximum_reads > 1
                    || r.maximum_response_bytes > 4 << 20
                    || r.aggregate_response_bytes > 4 << 20
                    || r.maximum_timeout_seconds > 60
            })
            || declaration.schema_version != 2
            || declaration.profile != ar::OCI_PROFILE
            || declaration.owner_id != owner
            || declaration.implementation_directive.sha256 != directive
            || declaration.implementation_directive.size_bytes != bytes
            || declaration.image_qualification_sha256 != ARCHIVE
            || target.local_image_id != INDEX
            || target.config_digest != CONFIG
            || target.manifest_digest != format!("sha256:{}", crate::olmo::WORKER_IMAGE)
        {
            return Err(conflict(
                "selected administrative publication policy or mandate differs",
            ));
        }
        // Account, region, repository, architecture and the immutable tag are fixed by v2.
        ar::validate_declaration(declaration)
    }
}
