//! Evidence from the independently checked, prospectively selected Tiny draw.
//! These pure checks neither issue grants nor establish when the draw was selected.
use super::*;

pub const PROFILE: &str = "tiny_prospective_metrics_acceptance_v1";
pub const CHECKER: &str = "tiny_local_prospective_metrics_v1";
pub const DRAW: &str = "tiny_prospective_development_v1";
pub const ADAPTER: &str = "rust_tiny_prospective_stdio_v1";
pub(crate) const GENERATOR: &str = "f79c11055784d52e4b79e0359ec14d47eff4bd22814d13c66dc266d4fcdf2e8a";
pub const PRODUCER: &str = "08a204d28f1764c14abfa23e9b3b4398e199e13e760be3840ecb3743682e0de9";
// Digest of the complete 15-entry source map from the qualified Python descriptor.
// Interpreter identity, ABI and package versions still vary by enrolled image.
const SOURCES: &str = "ee4559725947bc709f8c82951d20c57b918c5dcf805504e1b5eb427352768615";
// The policy image changed only rust_tiny_bridge_v1.py in the source map.
// Require its complete release preimage before accepting this distinct map.
const POLICY_SOURCES: &str = "f6c613c4af0898458010be21250fa8094eb138f6814c1cbe06e28bcd58ec639b";
const TRAIN: &str = "1bc64586e8a26f972812097b64d57e740b3c6e8e4a3ac920c9b046e1d99b4988";
const DEV: &str = "556f51554a9c5992732e70e748295fc7471b461b92d29e02d7f6193d3f08fe85";
pub const EXTENSION: [&str; 3] = [
    "evaluation_profile",
    "draw_descriptor",
    "draw_descriptor_sha256",
];
pub const LIMITATION: &str = "Exact world and episode disjointness was checked within the draw and against known training and published development data. Confirmation and other prior draws were not compared. The boundary digest is a reference, not a proof of prospective timing.";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Descriptor {
    pub profile: String,
    pub purpose: String,
    pub seed: u32,
    pub boundary_sha256: String,
    pub generator_sha256: String,
    pub numpy_version: String,
    pub world_count: u32,
    pub primary_metric: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Draw {
    pub descriptor: Descriptor,
    pub descriptor_sha256: String,
    pub confirmation_comparison: String,
    pub other_prior_draws_comparison: String,
}

fn hash(value: &Value) -> Result<String, LabError> {
    Ok(format!(
        "{:x}",
        Sha256::digest(canonical_record_bytes(value)?)
    ))
}

pub(super) fn validate_data_identity(identity: &str) -> Result<(), LabError> {
    validate_digest(identity)?;
    if matches!(identity, TRAIN | DEV) {
        return Err(invalid(
            "historical data identity is ineligible for a prospective draw",
        ));
    }
    Ok(())
}

impl Draw {
    pub fn validate(&self) -> Result<(), LabError> {
        self.validate_purpose("episode")
    }

    pub(crate) fn validate_purpose(&self, purpose: &str) -> Result<(), LabError> {
        let d = &self.descriptor;
        validate_digest(&d.boundary_sha256)?;
        let fixture_seed = matches!(d.seed, 940000001 | 940000002);
        if d.profile != DRAW
            || d.purpose != purpose
            || fixture_seed != (purpose == "fixture")
            || matches!(d.seed, 26100801..=26100804)
            || d.world_count != 256
            || d.primary_metric != "post_edit_mse"
            || d.generator_sha256 != GENERATOR
            || d.numpy_version.is_empty()
            || d.numpy_version.len() > 200
            || d.numpy_version.contains('\0')
            || self.confirmation_comparison != "unknown"
            || self.other_prior_draws_comparison != "unknown"
            || self.descriptor_sha256 != hash(&to_value(d)?)?
        {
            return Err(invalid("ineligible prospective development descriptor"));
        }
        Ok(())
    }

    pub fn from_request(parameters: &Value, accepted_child: bool) -> Result<Self, LabError> {
        let mut keys = BTreeSet::from(["evaluation_name", "evaluation_identity"]);
        keys.extend(EXTENSION);
        if accepted_child {
            keys.extend(["expected_binding", "training_identity"]);
            if parameters["training_identity"] != TRAIN
                || !parameters["expected_binding"].is_object()
            {
                return Err(invalid("prospective child training source differs"));
            }
        }
        if parameters
            .as_object()
            .map(|p| p.keys().map(String::as_str).collect())
            != Some(keys)
            || parameters["evaluation_profile"] != DRAW
            || parameters["evaluation_name"] != "dev"
        {
            return Err(invalid("prospective development parameter closure differs"));
        }
        validate_data_identity(parameters["evaluation_identity"].as_str().unwrap_or(""))?;
        let draw = Self {
            descriptor: serde_json::from_value(parameters["draw_descriptor"].clone())
                .map_err(|_| invalid("invalid draw descriptor fields"))?,
            descriptor_sha256: parameters["draw_descriptor_sha256"]
                .as_str()
                .unwrap_or("")
                .to_owned(),
            confirmation_comparison: "unknown".into(),
            other_prior_draws_comparison: "unknown".into(),
        };
        draw.validate()?;
        Ok(draw)
    }

    /// The checked release digest names the canonical metadata *without* its self-hash.
    pub fn check_release(&self, bytes: &[u8], expected: &str) -> Result<(), LabError> {
        let release = decode_record_json(bytes)?;
        let members = [
            "schema_version",
            "adapter",
            "executable",
            "python",
            "interpreter_sha256",
            "torch_version",
            "numpy_version",
            "source_sha256",
        ];
        let sources = if expected == crate::activation::POLICY_DRAW { POLICY_SOURCES } else { SOURCES };
        if release
            .as_object()
            .map(|o| o.keys().map(String::as_str).collect::<BTreeSet<_>>())
            != Some(members.into_iter().collect())
            || canonical_record_bytes(&release)? != bytes
            || format!("{:x}", Sha256::digest(bytes)) != expected
            || release["schema_version"] != 2
            || release["adapter"] != ADAPTER
            || hash(&release["source_sha256"])? != sources
            || release["numpy_version"] != self.descriptor.numpy_version
        {
            return Err(invalid("prospective numerical release preimage differs"));
        }
        validate_digest(release["interpreter_sha256"].as_str().unwrap_or(""))?;
        for (name, limit) in [
            ("executable", 4096),
            ("python", 2000),
            ("torch_version", 200),
        ] {
            if !release[name]
                .as_str()
                .is_some_and(|s| !s.is_empty() && s.len() <= limit && !s.contains('\0'))
            {
                return Err(invalid("invalid prospective release metadata"));
            }
        }
        let executable = std::path::Path::new(release["executable"].as_str().unwrap());
        if !executable.is_absolute()
            || executable
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err(invalid("invalid prospective release interpreter path"));
        }
        Ok(())
    }

    pub fn check_receipt(
        &self,
        receipt: &Value,
        request_sha: &str,
        manifest_sha: &str,
        inputs: &BTreeMap<String, String>,
        outputs: &BTreeMap<String, String>,
        data_identity: &str,
    ) -> Result<(), LabError> {
        let roles = inputs.keys().map(String::as_str).collect::<BTreeSet<_>>();
        validate_data_identity(data_identity)?;
        if !(roles == BTreeSet::from(["checkpoint", "evaluation_data", "training_data"])
            || roles == BTreeSet::from(["evaluation_data", "parent_manifest", "parent_checkpoint"]))
            || outputs.keys().map(String::as_str).collect::<BTreeSet<_>>()
                != BTreeSet::from(["evaluation", "predictions"])
        {
            return Err(invalid("prospective checker artifact closure differs"));
        }
        for value in inputs
            .values()
            .chain(outputs.values())
            .map(String::as_str)
            .chain([request_sha, manifest_sha, data_identity])
        {
            validate_digest(value)?;
        }
        let expected = json!({"schema_version":3,"kind":CHECKER,"request_sha256":request_sha,
            "manifest_sha256":manifest_sha,"input_sha256":inputs,"output_sha256":outputs,"structural_load_verified":false,
            "evaluation_binding_verified":true,"metrics_consistency_verified":true,"model_accepted":false,"scientific_validity_established":false,
            "draw_verification":{"profile":DRAW,"purpose":self.descriptor.purpose,"descriptor_sha256":self.descriptor_sha256,
                "data_artifact_sha256":inputs["evaluation_data"],"data_identity":data_identity,
                "known_content_comparison":{"exact_world_disjoint":true,"exact_episode_disjoint":true,
                    "counts":{"train":4096,"published_dev":256,"draw":256},
                    "identities":{"train":TRAIN,"published_dev":DEV,"draw":data_identity}},
                "confirmation_comparison":"unknown","other_prior_draws_comparison":"unknown"}});
        if receipt != &expected {
            return Err(invalid(
                "prospective checker does not bind exact selected inputs, outputs or comparisons",
            ));
        }
        Ok(())
    }
}

// A field explicitly set to null on an old V1 record must continue to fail.
// Absence alone selects its original wire shape.
pub(super) fn present<'de, D: serde::Deserializer<'de>>(
    decoder: D,
) -> Result<Option<Draw>, D::Error> {
    Draw::deserialize(decoder).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Raw request, manifest and independent checker from two fresh local Python
    // processes on the reserved fixture draw, plus the installed --describe-draw.
    // The fixture contains only hashes and metadata; the parent was not scored again.
    fn fixture() -> Value {
        serde_json::from_str(include_str!("python_fixture.json")).unwrap()
    }

    #[test]
    fn python_fixture_preimage_and_checker_exact_bytes_match_but_fixture_is_ineligible() {
        let f = fixture();
        let params = &f["request"]["parameters"];
        let checker = &f["receipt"];
        let d = Draw {
            descriptor: serde_json::from_value(params["draw_descriptor"].clone()).unwrap(),
            descriptor_sha256: params["draw_descriptor_sha256"].as_str().unwrap().into(),
            confirmation_comparison: "unknown".into(),
            other_prior_draws_comparison: "unknown".into(),
        };
        d.validate_purpose("fixture").unwrap();
        assert!(Draw::from_request(params, false).is_err());
        assert!(d.validate().is_err());
        let mut release = f["release"].clone();
        let release_sha = release
            .as_object_mut()
            .unwrap()
            .remove("release_sha256")
            .unwrap();
        let expected = release_sha.as_str().unwrap();
        d.check_release(&canonical_record_bytes(&release).unwrap(), expected)
            .unwrap();
        assert!(d
            .check_release(&canonical_record_bytes(&f["release"]).unwrap(), expected)
            .is_err());
        let mut hosted = release.clone();
        hosted["executable"] = json!("/usr/local/bin/python3.12");
        hosted["interpreter_sha256"] = json!("4dbf3143240288fb2170257ffaa7bd030cdda5d2703d1f5f30b627042267e2e3");
        hosted["python"] = json!("3.12.15 (main, Oct  6 2026, 02:02:31) [GCC 12.2.0]");
        hosted["torch_version"] = json!("2.10.0+cpu");
        hosted["source_sha256"]["rust_tiny_bridge_v1.py"] = json!("657824bae75e124291cebdc70cc798dc62b2e75ea181c8b23ae0f9f0cdaa9376");
        d.check_release(&canonical_record_bytes(&hosted).unwrap(), crate::activation::POLICY_DRAW).unwrap();
        hosted["torch_version"] = json!("changed");
        assert!(d.check_release(&canonical_record_bytes(&hosted).unwrap(), &hash(&hosted).unwrap()).is_err());
        release["adapter"] = json!("rust_tiny_local_v1");
        let fake_hash = hash(&release).unwrap();
        assert!(d
            .check_release(&canonical_record_bytes(&release).unwrap(), &fake_hash)
            .is_err());
        assert_eq!(hash(checker).unwrap(), f["receipt_sha256"]);
        let inputs = f["request"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().into(),
                    r["sha"].as_str().unwrap().into(),
                )
            })
            .collect();
        let outputs = f["manifest"]["outputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["name"].as_str().unwrap().into(),
                    r["sha256"].as_str().unwrap().into(),
                )
            })
            .collect();
        // The request contains no floating-point numbers for the unchanged parent.
        let req = hash(&f["request"]).unwrap();
        let manifest = checker["manifest_sha256"].as_str().unwrap();
        let data = params["evaluation_identity"].as_str().unwrap();
        d.check_receipt(checker, &req, manifest, &inputs, &outputs, data)
            .unwrap();
        for (pointer, bad) in [
            ("/schema_version", json!(2)),
            ("/kind", json!(super::super::CHECKER_PROFILE)),
            ("/request_sha256", json!(DEV)),
            ("/manifest_sha256", json!(DEV)),
            ("/model_accepted", json!(true)),
            ("/input_sha256/evaluation_data", json!(DEV)),
            ("/output_sha256/predictions", json!(DEV)),
            ("/output_sha256/evaluation", json!(DEV)),
            ("/evaluation_binding_verified", json!(false)),
            ("/draw_verification/purpose", json!("episode")),
            ("/draw_verification/data_identity", json!(DEV)),
            ("/draw_verification/descriptor_sha256", json!(DEV)),
            ("/draw_verification/data_artifact_sha256", json!(DEV)),
            (
                "/draw_verification/confirmation_comparison",
                json!("disjoint"),
            ),
            (
                "/draw_verification/other_prior_draws_comparison",
                json!("disjoint"),
            ),
            (
                "/draw_verification/known_content_comparison/exact_episode_disjoint",
                json!(false),
            ),
            (
                "/draw_verification/known_content_comparison/identities/train",
                json!(DEV),
            ),
            (
                "/draw_verification/known_content_comparison/counts/published_dev",
                json!(255),
            ),
        ] {
            let mut changed = checker.clone();
            *changed.pointer_mut(pointer).unwrap() = bad;
            assert!(
                d.check_receipt(&changed, &req, manifest, &inputs, &outputs, data)
                    .is_err(),
                "{pointer}"
            );
        }
        let mut extra = checker.clone();
        extra["draw_verification"]["approved"] = json!(true);
        assert!(d
            .check_receipt(&extra, &req, manifest, &inputs, &outputs, data)
            .is_err());
        let mut absent = outputs.clone();
        absent.remove("evaluation");
        assert!(d
            .check_receipt(checker, &req, manifest, &inputs, &absent, data)
            .is_err());
    }

    #[test]
    fn episode_metadata_requires_exact_profile_seed_generator_and_selected_descriptor() {
        // Synthetic metadata only. This test never generates, scores or relabels arrays.
        let desc = json!({"profile":DRAW,"purpose":"episode","seed":4294967295u32,"boundary_sha256":"a".repeat(64),
            "generator_sha256":GENERATOR,"numpy_version":"test-only","world_count":256,"primary_metric":"post_edit_mse"});
        let params = json!({"evaluation_name":"dev","evaluation_identity":"9".repeat(64),"evaluation_profile":DRAW,
            "draw_descriptor":desc,"draw_descriptor_sha256":hash(&desc).unwrap()});
        assert!(Draw::from_request(&params, false).is_ok());
        assert!(Draw::from_request(&params, true).is_err());
        for historical in [TRAIN, DEV] {
            let mut changed = params.clone();
            changed["evaluation_identity"] = json!(historical);
            assert!(Draw::from_request(&changed, false).is_err());
        }
        for (field, value) in [
            ("seed", json!(26100801)),
            ("seed", json!(940000002)),
            ("seed", json!(true)),
            ("purpose", json!("fixture")),
            ("generator_sha256", json!(DEV)),
            ("world_count", json!(1)),
            ("primary_metric", json!("overall_mse")),
            ("unexpected", json!("extension")),
        ] {
            let mut changed = params.clone();
            changed["draw_descriptor"][field] = value;
            changed["draw_descriptor_sha256"] = json!(hash(&changed["draw_descriptor"]).unwrap());
            assert!(Draw::from_request(&changed, false).is_err(), "{field}");
        }
    }
}
