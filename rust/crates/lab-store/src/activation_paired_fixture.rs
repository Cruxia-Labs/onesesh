//! Feature-gated inert paired target. Never used by a production verifier.
use super::*;
const PROFILE: &str = "test_fixture_paired_tiny_target_v1";
pub(super) fn validate(
    verifier_profile: &str, provenance: &str, schema: u32, activation_profile: &str,
    capability: &core::Capability, target: &TargetEnrollment, raw: &[u8],
) -> Result<(), LabError> {
    need(verifier_profile == FIXTURE && provenance == FIXTURE
        && schema == 2 && activation_profile == core::PAIRED_TINY_PROFILE,
        "paired fixture requires explicit fixture verifier and document")?;
    need(target.adapter_config.path != Path::new(crate::tiny_release::FIXED_SENDER_PATH)
        && target.adapter_config.path != Path::new(crate::tiny_release::MIXED_SENDER_PATH),
        "paired fixture cannot select a production sender path")?;
    need(matches!(capability, core::Capability::Tiny {
        adapter_release_sha256, evaluation_release_sha256: Some(eval), ..
    } if adapter_release_sha256 == core::MIXED_TRAIN && eval == core::MIXED_DRAW),
        "paired fixture release roles differ")?;
    let parsed=lab_core::decode_record_json(raw)?;
    need(parsed == json!({"schema_version":1,"profile":PROFILE,
        "work_root":target.work_root.path,
        "release":{"release_sha256":core::MIXED_TRAIN,"evaluation_release_sha256":core::MIXED_DRAW}}),
        "paired fixture sender must be exact inert declaration without credentials")
}
#[cfg(test)]
mod tests {
    use super::*;
    fn fixture() -> (core::Capability,TargetEnrollment,Value) {
        let target=TargetEnrollment {capability_id:"fixture".into(),
            adapter_config:FilePin {path:PathBuf::from("/tmp/inert-paired-target.json"),sha256:"1".repeat(64)},
            work_root:DirectoryIdentity {path:PathBuf::from("/tmp/inert-paired-work"),device:1,inode:2}};
        let capability=core::Capability::Tiny {capability_id:"fixture".into(),
            adapter_release_sha256:core::MIXED_TRAIN.into(),evaluation_release_sha256:Some(core::MIXED_DRAW.into()),
            target_enrollment_sha256:"2".repeat(64),maximum_timeout_seconds:30,
            maximum_input_bytes:1024,maximum_output_bytes:1024,
            maximum_reservation_nano_usd:lab_accounting::Money::ZERO};
        let sender=json!({"schema_version":1,"profile":PROFILE,"work_root":target.work_root.path,
            "release":{"release_sha256":core::MIXED_TRAIN,"evaluation_release_sha256":core::MIXED_DRAW}});
        (capability,target,sender)
    }
    fn check(v:&str,p:&str,s:u32,a:&str,c:&core::Capability,t:&TargetEnrollment,j:&Value)->bool {
        validate(v,p,s,a,c,t,&serde_json::to_vec(j).unwrap()).is_ok()
    }
    #[test]
    fn explicit_inert_pair_is_accepted_and_every_missing_guard_refuses() {
        let (c,t,j)=fixture();
        assert!(check(FIXTURE,FIXTURE,2,core::PAIRED_TINY_PROFILE,&c,&t,&j));
        for (v,p,s,a) in [(LINUX_CHECKER,FIXTURE,2,core::PAIRED_TINY_PROFILE),
            (FIXTURE,LINUX,2,core::PAIRED_TINY_PROFILE),(FIXTURE,FIXTURE,1,core::PAIRED_TINY_PROFILE),
            (FIXTURE,FIXTURE,2,core::PROFILE)] {
            assert!(!check(v,p,s,a,&c,&t,&j));
        }
        for path in [crate::tiny_release::FIXED_SENDER_PATH,crate::tiny_release::MIXED_SENDER_PATH] {
            let mut changed=t.clone();changed.adapter_config.path=PathBuf::from(path);
            assert!(!check(FIXTURE,FIXTURE,2,core::PAIRED_TINY_PROFILE,&c,&changed,&j));
        }
        for field in ["profile","credentials","work_root","release"] {
            let mut changed=j.clone();
            match field { "profile"=>changed[field]=json!(crate::tiny_release::MIXED_SENDER_PROFILE),
                "credentials"=>changed[field]=json!({"key":"inert"}),"work_root"=>changed[field]=json!("/tmp/other"),
                _=>changed[field]["evaluation_release_sha256"]=json!(core::MIXED_TRAIN) }
            assert!(!check(FIXTURE,FIXTURE,2,core::PAIRED_TINY_PROFILE,&c,&t,&changed));
        }
        let mut wrong=c.clone();
        if let core::Capability::Tiny { evaluation_release_sha256,.. }=&mut wrong { *evaluation_release_sha256=None; }
        assert!(!check(FIXTURE,FIXTURE,2,core::PAIRED_TINY_PROFILE,&wrong,&t,&j));
    }
}
