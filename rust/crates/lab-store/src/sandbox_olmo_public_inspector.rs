//! Scientific receipt for the public-path environment inspector. The SDK request
//! selects the access modes. Guest VFS flags are observations at inspection time.
use super::{invalid, olmo, storage, Value, MANIFEST};
use base64::{engine::general_purpose::STANDARD, Engine};
use lab_core::LabError;
use serde_json::json;

use crate::sandbox::olmo_probe::public_inspector::{enrolled_markers, Contract};
#[cfg(test)]
use crate::sandbox::olmo_probe::public_inspector::{
    GUEST_SHA as GUEST, MARKER_INPUT_SHA as MARKER_INPUT,
};
const MAX_PUBLIC_INSPECTOR_WIRE: usize = 12 * 1024;
const TENSOR_BYTES: u64 = 17_939_874_840;
const TRAINING_BYTES: u64 = 23_919_833_120;
const ASSET_BYTES: u64 = 5_946_844_695;
const FILES: [&str; 7] = [
    "config.json",
    "tokenizer.json",
    "tokenizer_config.json",
    "special_tokens_map.json",
    "model.safetensors.index.json",
    "model-00001-of-00002.safetensors",
    "model-00002-of-00002.safetensors",
];
const ROLES: [&str; 2] = ["scratch", "publication"];
const ROOTS: [&str; 2] = [
    "/scratch/olmo/onesesh-olmo-work-v1",
    "/published/olmo/onesesh-olmo-work-v1",
];

pub(in crate::sandbox) struct Selection {
    contract: Contract,
    markers: [String; 2],
    wire_sha256: String,
    ticket_sha256: String,
}

impl Selection {
    pub(in crate::sandbox) fn accepts_create(
        &self,
        ticket: &Value,
        wire: &[u8],
    ) -> Result<bool, LabError> {
        Ok(!wire.is_empty()
            && wire.len() <= MAX_PUBLIC_INSPECTOR_WIRE
            && sagrada_lab::sha256(wire) == self.wire_sha256
            && sagrada_lab::sha256(&lab_core::canonical_record_bytes(ticket)?)
                == self.ticket_sha256)
    }

    pub(super) fn from_sender(
        sender: &Value,
        role: olmo::Role,
        origin: &Value,
        archives: &lab_artifacts::ArchiveStore,
    ) -> Result<Option<Self>, LabError> {
        let enrolled = Contract::from_sender(sender, role)?;
        if Contract::from_ticket(&origin["ticket"])? != enrolled {
            return Err(invalid(
                "Inspector receipt contract differs between sender and owned ticket",
            ));
        }
        let Some(contract) = enrolled else {
            return Ok(None);
        };
        let markers = enrolled_markers(&contract, sender, archives)?;
        Self::bind(contract, markers, sender, origin).map(Some)
    }

    fn bind(
        contract: Contract,
        markers: [String; 2],
        sender: &Value,
        origin: &Value,
    ) -> Result<Self, LabError> {
        let decode = |v: &Value| {
            STANDARD
                .decode(v.as_str().unwrap_or_default())
                .map_err(storage)
        };
        let frame = lab_core::decode_record_json(&decode(&origin["frame_base64"])?)?;
        let wire = decode(&frame["prepared_proto_base64"])?;
        let deployment = &sender["deployment"];
        let deployment_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(deployment)?);
        let ticket = &origin["ticket"];
        if ticket["deployment_sha256"] != deployment_sha
            || sender["deployment_sha256"] != deployment_sha
            || ticket["workspace_id"] != deployment["workspace_id"]
            || ticket["reservation_nano_usd"] != deployment["reservation_nano_usd"]
        {
            return Err(invalid(
                "Public inspector deployment differs from its owned ticket",
            ));
        }
        let mut effect = serde_json::Map::new();
        for key in [
            "authority_generation",
            "execution_id",
            "attempt_id",
            "worker_id",
            "claim_command_id",
            "claim_head",
            "consumption_command_id",
        ] {
            let value = ticket[key]
                .as_str()
                .filter(|v| !v.is_empty())
                .ok_or_else(|| invalid("Missing owned inspector effect field"))?;
            effect.insert(key.to_owned(), Value::String(value.to_owned()));
        }
        if wire.len() > MAX_PUBLIC_INSPECTOR_WIRE {
            return Err(invalid(
                "Public inspector request exceeds its selected bound",
            ));
        }
        let selection = Self {
            contract,
            markers,
            wire_sha256: sagrada_lab::sha256(&wire),
            ticket_sha256: sagrada_lab::sha256(&lab_core::canonical_record_bytes(ticket)?),
        };
        selection.check_wire(&wire, deployment, &Value::Object(effect))?;
        Ok(selection)
    }

    #[cfg(test)]
    pub(super) fn generated() -> Self {
        Self::generated_create().0
    }

    #[cfg(test)]
    pub(super) fn generated_create() -> (Self, Value) {
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/olmo_public_inspector_generated.json"
        ))
        .unwrap();
        let sdk = include_bytes!("../fixtures/olmo_public_inspector_generated.protobuf");
        let inner =
            lab_core::canonical_record_bytes(&json!({"prepared_proto_base64":STANDARD.encode(sdk),
            "prepared_proto_sha256":sagrada_lab::sha256(sdk)}))
            .unwrap();
        let dep = &fixture["deployment"];
        let dep_sha = sagrada_lab::sha256(&lab_core::canonical_record_bytes(dep).unwrap());
        let receipt = json!({"schema":"olmo-public-inspector-receipt-selection/1","guest_sha256":GUEST,"marker_input_sha256":MARKER_INPUT});
        let markers = ["1".repeat(64), "2".repeat(64)];
        let sender = json!({"schema":"olmo-gpu-probe-sender-release/2", "deployment":dep,"deployment_sha256":dep_sha,
            "public_inspector_receipt":receipt,"public_inspector_marker_sha256s":{"scratch":markers[0],"publication":markers[1]}});
        let mut ticket = fixture["effect"].clone();
        ticket["public_inspector_receipt"] = receipt;
        ticket["deployment_sha256"] = json!(dep_sha);
        ticket["request_sha256"] = dep["request_sha256"].clone();
        ticket["workspace_id"] = dep["workspace_id"].clone();
        ticket["reservation_nano_usd"] = dep["reservation_nano_usd"].clone();
        let contract = Contract::from_sender(&sender, olmo::Role::Inspector)
            .unwrap()
            .unwrap();
        assert_eq!(
            Contract::from_ticket(&ticket).unwrap().as_ref(),
            Some(&contract)
        );
        let selected = Self::bind(
            contract,
            markers,
            &sender,
            &json!({"ticket":ticket,"frame_base64":STANDARD.encode(inner)}),
        )
        .unwrap();
        (selected, ticket)
    }

    fn check_wire(&self, wire: &[u8], deployment: &Value, effect: &Value) -> Result<(), LabError> {
        if self.contract.wire(deployment, effect, &self.markers)? != wire {
            return Err(invalid("Public inspector program, marker arguments, resources or SDK volume declarations differ"));
        }
        Ok(())
    }

    pub(super) fn check(&self, raw: &[u8], gpu: &str) -> Result<(), LabError> {
        let v = lab_core::decode_record_json(raw)?;
        let permissions = &v["model_assets"]["file_vfs_readonly"];
        let root_flag = &v["model_assets"]["root_vfs_readonly"];
        if permissions.as_object().map(|m| m.len()) != Some(FILES.len())
            || FILES.iter().any(|name| !permissions[*name].is_boolean())
            || !root_flag.is_boolean()
        {
            return Err(invalid("Incomplete public model VFS observations"));
        }
        let prospective = json!({"schema":"olmo-worker-prospective-inputs/1","model":"allenai/OLMo-2-0425-1B",
            "revision":"a1847dff35000b4271fa70afc5db10fd29fedbdf","plan_sha256":olmo::PLAN,"writer_command_sha256":olmo::WRITER,
            "asset_manifest_sha256":MANIFEST,"cache_receipt_sha256":"11c684f3a9f6b38ff2c01aae97451ed197512ae4e883d04ecb25e267321d44be",
            "asset_files":FILES.len(),"asset_bytes":ASSET_BYTES,"updates":3,"checkpoint_updates":[2,3],
            "native_training_tensor_bytes":TRAINING_BYTES,"checkpoint_tensors_each_bytes":TENSOR_BYTES,"separate_checkpoint_copies_per_mount":2,
            "checkpoint_tensors_scratch_and_publication_bytes":4*TENSOR_BYTES,"actual_peak_memory_bytes":null,"model_loaded":false,"dispatch_authorized":false});
        let observed_gpu = &v["gpu"];
        check_gpu(observed_gpu, gpu)?;
        let mut spaces = json!({});
        let mut pools: Vec<(u64, Vec<&str>, u64)> = Vec::new();
        for (i, role) in ROLES.iter().copied().enumerate() {
            let workspace = &v["workspaces"][role];
            let device = workspace["device"]
                .as_u64()
                .ok_or_else(|| invalid("Missing workspace device"))?;
            let free = workspace["free_bytes"]
                .as_u64()
                .ok_or_else(|| invalid("Missing workspace free bytes"))?;
            spaces[role] = json!({"path":ROOTS[i],"marker_sha256":self.markers[i],"device":device,"free_bytes":free,
                "vfs_readonly":false,"worker_write_search_access":true});
            if let Some((_, roles, available)) = pools.iter_mut().find(|(id, _, _)| *id == device) {
                roles.push(role);
                *available = (*available).min(free);
            } else {
                pools.push((device, vec![role], free));
            }
        }
        let mut snapshot = Vec::new();
        for (_, roles, free) in pools {
            let floor = 2 * TENSOR_BYTES * roles.len() as u64;
            if free <= floor {
                return Err(invalid("Insufficient public workspace capacity"));
            }
            snapshot.push(json!({"roles":roles,"free_bytes":free,"tensor_floor_bytes":floor}));
        }
        let expected = json!({"schema":"olmo-public-environment-observation/1","prospective":prospective,
            "model_assets":{"public_root":"/assets/olmo","files":FILES.len(),"verified_payload_bytes":ASSET_BYTES,
                "manifest_sha256":MANIFEST,"root_vfs_readonly":root_flag,"file_vfs_readonly":permissions},
            "workspaces":spaces,"writer_storage_snapshot":snapshot,"gpu":observed_gpu,"external_mount_custody_verified":false,
            "model_write_test_performed":false,"model_loaded":false,"checkpoint_reload_verified":false,"actual_peak_memory_bytes":null,
            "training_started":false,"dispatch_authorized":false});
        if v != expected {
            return Err(invalid(
                "Public environment result differs from the selected inspector",
            ));
        }
        Ok(())
    }
}

fn check_gpu(observed: &Value, gpu: &str) -> Result<(), LabError> {
    let name = observed["name"].as_str().unwrap_or_default();
    let family = match gpu {
        "A100-40GB" | "A100-80GB" => "A100",
        "H100" => "H100",
        "L40S" => "L40S",
        _ => return Err(invalid("Unknown public inspector GPU")),
    };
    let free = observed["free_bytes"].as_u64().unwrap_or_default();
    let total = observed["total_bytes"].as_u64().unwrap_or_default();
    if !name
        .to_ascii_uppercase()
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|word| word == family)
        || free <= TRAINING_BYTES
        || total < free
        || (gpu == "A100-40GB" && total > 48_000_000_000)
        || (gpu == "A100-80GB" && total < 75_000_000_000)
        || *observed
            != json!({"device":"cuda:0","name":name,"free_bytes":free,"total_bytes":total,
            "native_bf16_profile":"single-process single-device CUDA BF16 with FP32 masters; no DDP",
            "torch":"2.10.0+cu128","cuda":"12.8","package_versions":{"transformers":"5.2.0","tokenizers":"0.22.2","safetensors":"0.7.0"}})
    {
        return Err(invalid(
            "Public inspector CUDA device, runtime or resources differ",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_inspector_sdk_request_binds_program_effect_markers_and_mounts() {
        // Modal 1.4.2 serialized this request offline with the public guest and
        // generated attempt and marker values. No account or worker was used.
        let wire = include_bytes!("../fixtures/olmo_public_inspector_generated.protobuf");
        let fixture: Value = serde_json::from_str(include_str!(
            "../fixtures/olmo_public_inspector_generated.json"
        ))
        .unwrap();
        let selection = Selection::generated();
        let dep = &fixture["deployment"];
        let effect = &fixture["effect"];
        selection.check_wire(wire, dep, effect).unwrap();
        let mut other = effect.clone();
        other["attempt_id"] = json!("another-attempt");
        assert!(selection.check_wire(wire, dep, &other).is_err());
        let mut other = Selection::generated();
        other.markers.swap(0, 1);
        assert!(other.check_wire(wire, dep, effect).is_err());
        for original in [
            "asset digest differs",
            "vo-rUknypf0Im1OWVqfFfZY5w",
            "/scratch/olmo",
            "L40S",
        ] {
            let mut modified = wire.to_vec();
            let offset = modified
                .windows(original.len())
                .rposition(|s| s == original.as_bytes())
                .unwrap();
            modified[offset] ^= 1;
            assert!(
                selection.check_wire(&modified, dep, effect).is_err(),
                "{original}"
            );
        }
    }
}
