use super::*;
const VM: &str = "vo-abcdefghijklmnopqrstuv";
const ORIG: &[u8] = include_bytes!("../../tests/fixtures/qwen_mounted/input-manifest.json");
const SCIENCE: &[u8] = include_bytes!("../../tests/fixtures/qwen_mounted/science.json");
fn pair() -> Pair {
    Pair {
        schema: "catechism-qwen-mounted-pair/1".into(),
        decision_sha256: DECISION.into(),
        generation: "test-c16".into(),
        investigation_id: "inv-lab".into(),
        volume_id: VM.into(),
        seed_original_sha256: "a".repeat(64),
    }
}
fn report(v: &str, sel: &str) -> Value {
    let m = crate::decode_record_json(ORIG).unwrap();
    json!({"schema":"catechism-qwen-mounted-assets/1",
    "role":"verify","size_bytes":ASSET_BYTES,"manifest_sha256":MANIFEST,"verified_files":9,"volume_id":v,"selection_sha256":sel,"read_only":true,"files":m["files"]})
}
fn raw(v: &Value) -> Vec<u8> {
    canonical_record_bytes(v).unwrap()
}
#[test]
fn cold_report_requires_all_nine_hashes_in_the_enrolled_order() {
    let sel = "b".repeat(64);
    let v = report(VM, &sel);
    assert_eq!(
        verify_report(VM, &sel, ORIG, &raw(&v)).unwrap(),
        pin(&raw(&v))
    );
    let mut c = v.clone();
    c["files"][8]["sha256"] = json!("f".repeat(64));
    assert!(verify_report(VM, &sel, ORIG, &raw(&c)).is_err());
    let mut c = v.clone();
    c["files"].as_array_mut().unwrap().swap(1, 2);
    assert!(verify_report(VM, &sel, ORIG, &raw(&c)).is_err());
    for (field, new) in [
        ("volume_id", json!("vo-zyxwvutsrqponmlkjihgfe")),
        ("size_bytes", json!(1)),
        ("read_only", json!(false)),
        ("selection_sha256", json!("f".repeat(64))),
        ("extra", json!(true)),
    ] {
        let mut c = v.clone();
        c[field] = new;
        assert!(verify_report(VM, &sel, ORIG, &raw(&c)).is_err());
    }
    assert!(verify_report(
        VM,
        &sel,
        &raw(&crate::decode_record_json(ORIG).unwrap()),
        &raw(&v)
    )
    .is_err());
}
#[test]
fn outer_selection_preserves_science_and_separates_jobs() {
    let p = pair();
    assert_ne!(
        p.ids(Role::Verify).unwrap(),
        p.ids(Role::Calibrate).unwrap()
    );

    let verified = VerificationRef {
        report_sha256: "e".repeat(64),
        collection_head: "a".repeat(64),
    };
    let mut other = p.clone();
    other.decision_sha256 = "1".repeat(64);
    assert!(other.digest().is_err());
    for role in [Role::Verify, Role::Calibrate] {
        let guest = role.guest_sha256().to_owned();
        let c = (role == Role::Calibrate).then_some(&verified);
        let (m, d) = role.limits();
        let v = json!({"schema":"catechism-qwen-mounted-selection/1","role":role,"volume_id":VM,
            "science":crate::decode_record_json(SCIENCE).unwrap(),"science_sha256":SCIENCE_REQUEST,"manifest_sha256":MANIFEST,
            "verification_sha256":c.map(|v|&v.report_sha256),"guest_sha256":guest,"mount_path":MOUNT,"timeout_seconds":d,
            "memory_mib":m,"maximum_nano_usd":role.reservation()});
        assert_eq!(
            verify_selection(&p, role, &raw(&v), SCIENCE, &guest, c).unwrap(),
            pin(&raw(&v))
        );
        for (field, different) in [
            ("volume_id", json!("vo-zyxwvutsrqponmlkjihgfe")),
            ("mount_path", json!("/tmp")),
            ("role", json!("other")),
            ("maximum_nano_usd", json!(42)),
            ("timeout_seconds", json!(1)),
            ("verification_sha256", json!("c".repeat(64))),
        ] {
            let mut s = v.clone();
            s[field] = different;
            assert!(verify_selection(&p, role, &raw(&s), SCIENCE, &guest, c).is_err());
        }
        let mut inner = v.clone();
        inner["science"]["attempt_id"] = json!("attempt_another");
        assert!(verify_selection(&p, role, &raw(&inner), SCIENCE, &guest, c).is_err());
    }
}

#[test]
fn complete_native_wire_matches_independent_python_sdk_for_new_volume_and_report() {
    let volume = "vo-XXXXXXXXXXXXXXXXXXXXXX";
    let report = "aea79940bf6b9ceb54af81a35ee5b12f4c920ac9b6f8fb7887420e0a6409ba72";
    let values = [
        (
            Role::Verify,
            None,
            8995,
            "3571d22f383445eb060e17792d6957002463b5462bbddc3f69c2817bc7548f5c",
        ),
        (
            Role::Calibrate,
            Some(report),
            10636,
            "05d41325e8742d623dc276243fc4d4182e772fe78bf34abb6b45f21e1b04422e",
        ),
    ];
    for (role, r, size, hash) in values {
        let native = create_bytes(role, volume, r).unwrap();
        assert_eq!(native.len(), size);
        assert_eq!(pin(&native), hash);
    }
}
