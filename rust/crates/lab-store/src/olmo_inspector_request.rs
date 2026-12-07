//! Closed selection for the public-path OLMo inspector. The caller chooses an
//! enrolled deployment. The archived sender release selects the guest program.
use super::{hash, invalid, storage, Deployment};
use lab_artifacts::ArchiveStore;
use lab_core::{activation, execution, olmo, LabError, StateReader};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

pub(crate) const GUEST_SHA: &str =
    "4852c1904ca78cc115ecf7ec6735ad0c84a9357990d9ea1cbf39d7e2a78faa9e";
pub(crate) const MARKER_INPUT_SHA: &str =
    "dbb70c041e7e856edb61ff375e8fe0c967067d9afdfd54f51bb876581da946d3";
const GUEST: &str = include_str!("../../../../src/research_lab/olmo_public_inspector_guest.py");
const PUBLIC_SENDER: &str = "olmo-gpu-probe-sender-release/2";

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Contract {
    schema: String,
    guest_sha256: String,
    marker_input_sha256: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MarkerPins {
    scratch: String,
    publication: String,
}

impl Contract {
    fn parse(value: &Value) -> Result<Self, LabError> {
        let contract: Self = serde_json::from_value(value.clone()).map_err(storage)?;
        if contract.schema != "olmo-public-inspector-receipt-selection/1"
            || contract.guest_sha256 != GUEST_SHA
            || contract.marker_input_sha256 != MARKER_INPUT_SHA
        {
            return Err(invalid("Unknown public inspector selection"));
        }
        Ok(contract)
    }

    pub(crate) fn from_sender(sender: &Value, role: olmo::Role) -> Result<Option<Self>, LabError> {
        let contract = sender.get("public_inspector_receipt");
        let markers = sender.get("public_inspector_marker_sha256s");
        if sender["schema"] != PUBLIC_SENDER {
            let legacy = if role == olmo::Role::Inspector {
                "olmo-gpu-probe-sender-release/1"
            } else {
                "olmo-gpu-role-sender-release/1"
            };
            if sender["schema"] != legacy || contract.is_some() || markers.is_some() {
                return Err(invalid(
                    "Public inspector fields require the selected sender release",
                ));
            }
            return Ok(None);
        }
        if role != olmo::Role::Inspector || markers.is_none() {
            return Err(invalid(
                "Public inspector sender role or marker selection differs",
            ));
        }
        let selected =
            Self::parse(contract.ok_or_else(|| invalid("Missing public inspector selector"))?)?;
        Self::sender_markers(sender)?;
        Ok(Some(selected))
    }

    pub(crate) fn from_ticket(ticket: &Value) -> Result<Option<Self>, LabError> {
        let Some(value) = ticket.get("public_inspector_receipt") else {
            return Ok(None);
        };
        if ticket["request_sha256"] != olmo::PROBE || ticket.get("role").is_some() {
            return Err(invalid(
                "Public inspector selection requires the fixed inspector ticket",
            ));
        }
        Ok(Some(Self::parse(value)?))
    }

    fn sender_markers(sender: &Value) -> Result<[String; 2], LabError> {
        let p: MarkerPins =
            serde_json::from_value(sender["public_inspector_marker_sha256s"].clone())
                .map_err(storage)?;
        lab_core::validate_digest(&p.scratch)?;
        lab_core::validate_digest(&p.publication)?;
        if p.scratch == p.publication {
            return Err(invalid("Public inspector role markers must be distinct"));
        }
        Ok([p.scratch, p.publication])
    }

    pub(crate) fn verify_marker_input(
        &self,
        sender: &Value,
        raw: &[u8],
    ) -> Result<[String; 2], LabError> {
        if raw.len() > 8192 || sagrada_lab::sha256(raw) != self.marker_input_sha256 {
            return Err(invalid(
                "Public inspector marker input differs from its enrollment",
            ));
        }
        let original = lab_core::decode_record_json(raw)?;
        let markers = Self::sender_markers(sender)?;
        if original["grants"]["scratch"]["content_sha256"].as_str() != Some(markers[0].as_str())
            || original["grants"]["publication"]["content_sha256"].as_str()
                != Some(markers[1].as_str())
        {
            return Err(invalid(
                "Public inspector sender markers differ from enrolled roles",
            ));
        }
        Ok(markers)
    }

    pub(crate) fn wire(
        &self,
        document: &Value,
        effect: &Value,
        markers: &[String; 2],
    ) -> Result<Vec<u8>, LabError> {
        let keys = [
            "authority_generation",
            "execution_id",
            "attempt_id",
            "worker_id",
            "claim_command_id",
            "claim_head",
            "consumption_command_id",
        ];
        if effect.as_object().map(|fields| fields.len()) != Some(keys.len())
            || !keys
                .iter()
                .all(|key| effect[*key].as_str().is_some_and(|text| !text.is_empty()))
        {
            return Err(invalid(
                "Public inspector requires the original seven-field effect",
            ));
        }
        lab_core::validate_digest(effect["claim_head"].as_str().unwrap_or_default())?;
        for pin in markers {
            lab_core::validate_digest(pin)?;
        }
        if markers[0] == markers[1] {
            return Err(invalid("Repeated public inspector marker"));
        }
        let deployment: Deployment = serde_json::from_value(document.clone()).map_err(storage)?;
        deployment.validate(olmo::PROBE, deployment.reservation_nano_usd)?;
        if deployment.request_sha256 != olmo::PROBE
            || deployment.image_manifest_sha256 != olmo::WORKER_IMAGE
            || deployment.worker_release_sha256 != olmo::WORKER
            || sagrada_lab::sha256(GUEST.as_bytes()) != self.guest_sha256
            || deployment.volumes.assets != "vo-rUknypf0Im1OWVqfFfZY5w"
            || deployment.volumes.scratch != "vo-h14q72ZmJsrI6Hop2AX2jJ"
            || deployment.volumes.publication != "vo-mbOLbUsq6xZI8Z17leEi8p"
        {
            return Err(invalid(
                "Public inspector worker or volume identity differs",
            ));
        }
        let previous_name = hash(&json!({"effect":effect,"deployment_sha256":hash(document)?}))?;
        let name = hash(
            &json!({"schema":"olmo-public-inspector-candidate/1","previous_name": previous_name,
            "guest_sha256":self.guest_sha256,"marker_input_sha256":self.marker_input_sha256}),
        )?;
        let mut args = Deployment::guest_prefix().to_vec();
        args.extend(["-c", GUEST, &markers[0], &markers[1]]);
        Ok(deployment.render(&name, &args, Some(false), false, None))
    }
}

pub(crate) fn enrolled_markers(
    contract: &Contract,
    sender: &Value,
    archives: &ArchiveStore,
) -> Result<[String; 2], LabError> {
    let bytes = archives
        .read(&contract.marker_input_sha256)
        .map_err(storage)?;
    contract.verify_marker_input(sender, &bytes)
}

pub(super) struct SelectedRequest {
    pub(super) contract: Option<Contract>,
    pub(super) wire: Vec<u8>,
    pub(super) sender_sha256: Option<String>,
}

/// Identify a past effect from its two immutable admission records. This
/// lookup reads no current policy and grants no start or spending authority.
pub(in crate::sandbox) fn original_admission(
    reader: &impl StateReader,
    exec: &execution::ExecutionData,
) -> Result<Option<activation::AdmittedEffect>, LabError> {
    let Some(row) = reader.entity(&format!("operational_execution:{}", exec.execution_id))? else {
        return Ok(None);
    };
    let bound: activation::OperationalExecution =
        serde_json::from_value(row.data).map_err(storage)?;
    let scope_row = reader
        .entity(&format!("operational_scope:{}", exec.scope_id))?
        .ok_or_else(|| invalid("Original operational scope missing"))?;
    let scope: activation::OperationalScope =
        serde_json::from_value(scope_row.data).map_err(storage)?;
    if row.version != 1
        || scope_row.version != 1
        || scope.scope_id != exec.scope_id
        || bound.execution_id != exec.execution_id
        || scope.entries.get(&exec.specification_sha256) != Some(&bound.admitted)
        || bound.admitted.effect.specification_sha256 != exec.specification_sha256
        || bound.admitted.effect.instrument_sha256 != exec.instrument_sha256
        || bound.admitted.effect.request_sha256 != exec.request_sha256
        || bound.admitted.effect.resource_class != exec.resource_class
        || bound.admitted.effect.reservation_nano_usd != exec.reservation_nano_usd
        || !matches!(
            bound.admitted.effect.effect,
            activation::Effect::Olmo { .. }
        )
    {
        return Err(invalid(
            "OLMo execution differs from its original scope and admission",
        ));
    }
    Ok(Some(bound.admitted))
}

/// Read the original execution binding so replay selects the same sender
/// after a pause or a later activation.
pub(super) fn selected_request(
    reader: &impl StateReader,
    archives: &ArchiveStore,
    exec: &execution::ExecutionData,
    deployment: &Deployment,
    generation: &str,
    effect: &Value,
) -> Result<SelectedRequest, LabError> {
    let role = if exec.request_sha256 == olmo::PROBE {
        olmo::Role::Inspector
    } else {
        olmo::Role::Parent
    };
    let Some(bound) = original_admission(reader, exec)? else {
        if lab_core::handoff::current(reader)?.is_some() {
            return Err(invalid(
                "Hosted OLMo inspector execution has no original activation binding",
            ));
        }
        let (contract, wire) = legacy_request(deployment, &exec.instrument_sha256, effect)?;
        return Ok(SelectedRequest {
            contract,
            wire,
            sender_sha256: None,
        });
    };
    if !matches!(bound.effect.effect, activation::Effect::Olmo {role: owned, ..} if role == owned) {
        return Err(invalid(
            "OLMo sender differs from the original execution role",
        ));
    }
    let id = &bound.activation.activation_id;
    let activation: activation::ActivationData = serde_json::from_value(
        reader
            .entity(&format!("authority_activation:{id}"))?
            .ok_or_else(|| invalid("Original OLMo activation missing"))?
            .data,
    )
    .map_err(storage)?;
    let [activation::Capability::Olmo { campaign, .. }] =
        activation.document.capabilities.as_slice()
    else {
        return Err(invalid("Original execution has no OLMo campaign"));
    };
    let resolved_campaign=lab_core::olmo_recovery::selected_campaign(reader,id,campaign,role,&exec.current_attempt_id)?;
    let campaign=resolved_campaign.as_ref();
    let stage = campaign
        .stages
        .get(&role)
        .ok_or_else(|| invalid("Original OLMo stage missing"))?;
    if activation.activation_id != *id
        || activation.document.target_generation != generation
        || stage.deployment_sha256 != exec.instrument_sha256
        || campaign.workspace_id != deployment.workspace_id
    {
        return Err(invalid("Original OLMo deployment differs from campaign"));
    }
    if role==olmo::Role::Parent && campaign.recovery_enrollment_sha256.is_some()!=deployment.staged_transport_sha256.is_some(){
        return Err(invalid("Parent deployment must use the enrolled staged transport"));
    }
    let (contract, wire) = archived_request(archives, stage, deployment, generation, role, effect)?;
    Ok(SelectedRequest {
        contract,
        wire,
        sender_sha256: Some(stage.sender_release_sha256.clone()),
    })
}

fn legacy_request(
    deployment: &Deployment,
    deployment_sha: &str,
    effect: &Value,
) -> Result<(Option<Contract>, Vec<u8>), LabError> {
    let name = hash(&json!({"effect":effect,"deployment_sha256":deployment_sha}))?;
    Ok((None, deployment.wire(&name)))
}

fn archived_request(
    archives: &ArchiveStore,
    stage: &olmo::Stage,
    deployment: &Deployment,
    generation: &str,
    role: olmo::Role,
    effect: &Value,
) -> Result<(Option<Contract>, Vec<u8>), LabError> {
    let raw = archives
        .read(&stage.sender_release_sha256)
        .map_err(storage)?;
    let sender = lab_core::decode_record_json(&raw)?;
    if sagrada_lab::sha256(&raw) != stage.sender_release_sha256
        || lab_core::canonical_record_bytes(&sender)? != raw
        || sender["generation"] != generation
        || sender["deployment_sha256"] != stage.deployment_sha256
        || sender["expected_workspace_id"] != deployment.workspace_id
        || hash(&sender["deployment"])? != stage.deployment_sha256
    {
        return Err(invalid(
            "Original OLMo sender differs from its enrolled deployment",
        ));
    }
    let Some(contract) = Contract::from_sender(&sender, role)? else {
        return legacy_request(deployment, &stage.deployment_sha256, effect);
    };
    let markers = enrolled_markers(&contract, &sender, archives)?;
    let wire = contract.wire(&sender["deployment"], effect, &markers)?;
    Ok((Some(contract), wire))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sender() -> Value {
        json!({"schema": PUBLIC_SENDER, "public_inspector_receipt": {
            "schema":"olmo-public-inspector-receipt-selection/1", "guest_sha256":GUEST_SHA,
            "marker_input_sha256":MARKER_INPUT_SHA}, "public_inspector_marker_sha256s":{
                "scratch":"1".repeat(64), "publication":"2".repeat(64)}})
    }

    #[test]
    fn public_inspector_wire_matches_independent_sdk_fixture() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/olmo_public_inspector_generated.json"
        ))
        .unwrap();
        let sender = sender();
        let contract = Contract::from_sender(&sender, olmo::Role::Inspector)
            .unwrap()
            .unwrap();
        let markers = Contract::sender_markers(&sender).unwrap();
        assert_eq!(
            contract
                .wire(&fixture["deployment"], &fixture["effect"], &markers)
                .unwrap(),
            include_bytes!("../fixtures/olmo_public_inspector_generated.protobuf").as_slice()
        );
        let mut other = fixture.clone();
        other["deployment"]["volumes"]["scratch"] = json!("vo-another");
        assert!(contract
            .wire(&other["deployment"], &fixture["effect"], &markers)
            .is_err());
        let mut extra = fixture["effect"].clone();
        extra["program"] = json!("different");
        assert!(contract
            .wire(&fixture["deployment"], &extra, &markers)
            .is_err());
        let mut switched = markers;
        switched.swap(0, 1);
        assert_ne!(
            contract
                .wire(&fixture["deployment"], &fixture["effect"], &switched)
                .unwrap(),
            include_bytes!("../fixtures/olmo_public_inspector_generated.protobuf").as_slice()
        );
    }

    #[test]
    fn public_inspector_enrollment_compares_both_roles_against_original_bytes() {
        let sender = sender();
        let mut contract = Contract::from_sender(&sender, olmo::Role::Inspector)
            .unwrap()
            .unwrap();
        let bytes = lab_core::canonical_record_bytes(&json!({"grants":{
            "scratch":{"content_sha256":"1".repeat(64)}, "publication":{"content_sha256":"2".repeat(64)}}})).unwrap();
        assert!(contract.verify_marker_input(&sender, &bytes).is_err());
        // Exercise the comparison with a disposable enrollment. The public parser
        // rejects a caller attempting to select this generated archive digest.
        contract.marker_input_sha256 = sagrada_lab::sha256(&bytes);
        assert_eq!(
            contract.verify_marker_input(&sender, &bytes).unwrap(),
            ["1".repeat(64), "2".repeat(64)]
        );
        let mut switched = sender;
        switched["public_inspector_marker_sha256s"] =
            json!({"scratch":"2".repeat(64),"publication":"1".repeat(64)});
        assert!(contract.verify_marker_input(&switched, &bytes).is_err());
        switched["public_inspector_receipt"] = json!(contract);
        assert!(Contract::from_sender(&switched, olmo::Role::Inspector).is_err());
    }

    #[test]
    fn public_inspector_selector_requires_version_role_and_exact_ticket() {
        let selected = sender();
        let historical = json!({"schema":"olmo-gpu-probe-sender-release/1"});
        assert!(Contract::from_sender(&historical, olmo::Role::Inspector)
            .unwrap()
            .is_none());
        for role in [
            olmo::Role::Parent,
            olmo::Role::Writer,
            olmo::Role::ReadUpdate2,
            olmo::Role::ReadUpdate3,
        ] {
            assert!(Contract::from_sender(&selected, role).is_err());
            assert!(Contract::from_sender(
                &json!({"schema":"olmo-gpu-role-sender-release/1"}),
                role
            )
            .unwrap()
            .is_none());
        }
        for omitted in [
            "public_inspector_receipt",
            "public_inspector_marker_sha256s",
        ] {
            let mut value = selected.clone();
            value.as_object_mut().unwrap().remove(omitted);
            assert!(Contract::from_sender(&value, olmo::Role::Inspector).is_err());
        }
        let mut old = selected.clone();
        old["schema"] = historical["schema"].clone();
        assert!(Contract::from_sender(&old, olmo::Role::Inspector).is_err());
        let mut ticket = json!({"request_sha256":olmo::PROBE});
        assert!(Contract::from_ticket(&ticket).unwrap().is_none());
        ticket["public_inspector_receipt"] = selected["public_inspector_receipt"].clone();
        assert!(Contract::from_ticket(&ticket).unwrap().is_some());
        ticket["role"] = json!("writer");
        assert!(Contract::from_ticket(&ticket).is_err());
        ticket.as_object_mut().unwrap().remove("role");
        ticket["request_sha256"] = json!(olmo::PARENT);
        assert!(Contract::from_ticket(&ticket).is_err());
    }

    #[test]
    fn public_inspector_reads_only_its_enrolled_stage_and_requires_marker_original() {
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/olmo_public_inspector_generated.json"
        ))
        .unwrap();
        let deployment_document = &fixture["deployment"];
        let deployment: Deployment = serde_json::from_value(deployment_document.clone()).unwrap();
        let deployment_pin = hash(deployment_document).unwrap();
        let effect = &fixture["effect"];
        let mut original = json!({"schema":"olmo-gpu-probe-sender-release/1","deployment":deployment_document,
            "deployment_sha256":deployment_pin,"expected_workspace_id":"ac-generated","generation":"gen"});
        let dir = tempfile::tempdir().unwrap();
        let archives = ArchiveStore::create(&dir.path().join("archive")).unwrap();
        let add = |doc: &Value| {
            archives
                .put(&lab_core::canonical_record_bytes(doc).unwrap())
                .unwrap()
                .sha256
        };
        let mut stage: olmo::Stage = serde_json::from_value(json!({
            "sender_release_sha256":add(&original),"deployment_sha256":deployment_pin,"timeout_seconds":120,
            "maximum_billable_seconds":120,"reservation_nano_usd":123})).unwrap();
        let selected = |stage: &olmo::Stage| {
            archived_request(
                &archives,
                stage,
                &deployment,
                "gen",
                olmo::Role::Inspector,
                effect,
            )
        };
        let (contract, wire) = selected(&stage).unwrap();
        let legacy_name =
            hash(&json!({"effect":effect,"deployment_sha256":deployment_pin})).unwrap();
        assert!(contract.is_none());
        assert_eq!(wire, deployment.wire(&legacy_name));
        let mut stale = original.clone();
        stale["generation"] = json!("previous");
        stage.sender_release_sha256 = add(&stale);
        assert!(selected(&stage).is_err());
        original
            .as_object_mut()
            .unwrap()
            .extend(sender().as_object().unwrap().clone());
        stage.sender_release_sha256 = add(&original);
        // Only this new sender is selected. The historical request remains in
        // the archive, but cannot replace its missing enrollment.
        assert!(selected(&stage).is_err());
    }
}
