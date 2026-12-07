//! Actual retained corpus is external to this crate. A missing named original is a
//! failed test on qualification runs. No provider, Docker or source extractor runs.
use super::*;
use crate::activation::verify_archived_mixed_tiny_sources as audit;

pub(super) fn build(store: &ArchiveStore, episode: &Path, source: &Path) -> (Value, Selection) {
    let parent = episode.join("buildkit-exact-parent/observed-image");
    let mixed = episode.join("mixed-worker-linux");
    let origin = mixed.join("image-origin");
    let read = |p: PathBuf| fs::read(p).unwrap();
    let train = lab_core::decode_record_json(&read(parent.join("release.json"))).unwrap();
    let mut draw =
        lab_core::decode_record_json(&read(mixed.join("fixture-01/release-preimage.json")))
            .unwrap();
    draw["release_sha256"] = json!(tiny_release::MIXED_DRAW);
    let config = record(&json!({
        "schema_version":2, "profile":"fixed_mixed_tiny_host_supervisor_v2","peer_uid":11001,
        "image_id":tiny_release::MIXED_IMAGE,"training_release_sha256":tiny_release::MIXED_TRAIN,
        "draw_release_sha256":tiny_release::MIXED_DRAW,
        "docker_client_sha256":"adbc67ecdc2cd2d350c01a5964a205bd81470b485aba1fb90c2f559de9e4584f"
    }))
    .unwrap();
    let mut refs = BTreeMap::new();
    for (name, path) in [
        (
            "parent_manifest",
            episode.join("buildkit-parent/manifest.json"),
        ),
        ("parent_config", episode.join("buildkit-parent/config.json")),
        ("source_layer", origin.join("worker-layers").join(LAYER)),
        ("source_context", mixed.join("context.tar")),
        ("source_checker", origin.join("verify_source_layer.py")),
        ("source_transcript", origin.join("verified.json")),
        (
            "supervisor_v1",
            source.join("rust_tiny_host_supervisor_v1.py"),
        ),
        (
            "supervisor_v2",
            source.join("rust_tiny_host_supervisor_v2.py"),
        ),
        ("image_config", origin.join("fixed_host_oci_config")),
        ("manifest", origin.join("fixed_host_oci_manifest")),
        ("interpreter", parent.join("tiny_interpreter")),
    ] {
        put(store, &mut refs, name, &read(path)).unwrap();
    }
    // The pinned source context retains this exact one-line launcher change. It
    // does not imply that the interpreter was independently executed here.
    let old = fs::read_to_string(parent.join("fixed_host_worker_launcher")).unwrap();
    let new = old.replace("rust_tiny_stdio_v1", "rust_tiny_stdio_v2");
    put(store, &mut refs, "launcher", new.as_bytes()).unwrap();
    for name in draw["source_sha256"].as_object().unwrap().keys() {
        put(
            store,
            &mut refs,
            &format!("source:{name}"),
            &read(source.join(name)),
        )
        .unwrap();
    }
    put(store, &mut refs, "supervisor_config", &config).unwrap();
    let sender = json!({"schema_version":3, "profile":tiny_release::MIXED_SENDER_PROFILE,
        "training_release":train,"draw_release":draw,"image_id":tiny_release::MIXED_IMAGE,
        "supervisor_sha256":hash(&config),"target_evidence_sha256":"","work_root":"/var/lib/fixture"});
    (
        sender,
        Selection {
            schema_version: 1,
            profile: PROFILE.into(),
            objects: refs,
        },
    )
}

fn verify_selection(
    store: &ArchiveStore,
    sender: &Value,
    selection: &Selection,
    uid: u32,
) -> Result<(), LabError> {
    let mut sender = sender.clone();
    let bytes = record(selection)?;
    sender["target_evidence_sha256"] = json!(hash(&bytes));
    audit(store, &record(&sender)?, &bytes, uid)
}

#[test]
fn mixed_archive_contract_rejects_duplicate_or_unrecognized_fields() {
    for raw in [
        r#"{"schema_version":1,"profile":"a","objects":{},"profile":"b"}"#,
        r#"{"schema_version":1,"profile":"a","objects":{},"live":true}"#,
    ] {
        assert!(parse::<Selection>(raw.as_bytes()).is_err());
    }
}

#[test]
#[ignore = "requires selected mixed image originals and numerical sources"]
fn genuine_originals_and_rehashed_substitutions() {
    let inputs = PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_EPISODE").unwrap());
    let src = PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_SOURCES").unwrap());
    let tmp = tempfile::tempdir().unwrap();
    let store = ArchiveStore::create(&tmp.path().join("objects")).unwrap();
    let (sender, mut selected) = build(&store, &inputs, &src);
    verify_selection(&store, &sender, &selected, 11001).unwrap();

    let raw = record(&selected).unwrap();
    assert!(audit(&store, &record(&sender).unwrap(), &raw, 11001).is_err());
    assert!(verify_selection(&store, &sender, &selected, 11002).is_err());
    let mut other = sender.clone();
    other["training_release"] = sender["draw_release"].clone();
    other["draw_release"] = sender["training_release"].clone();
    assert!(verify_selection(&store, &other, &selected, 11001).is_err());

    for name in [
        "source:rust_tiny_stdio_v2.py",
        "supervisor_v1",
        "source_transcript",
        "source_checker",
        "source_layer",
        "interpreter",
        "image_config",
        "source_context",
    ] {
        let original = selected.objects.remove(name).unwrap();
        assert!(
            verify_selection(&store, &sender, &selected, 11001).is_err(),
            "missing {name}"
        );
        put(&store, &mut selected.objects, name, b"new rehashed content").unwrap();
        assert!(
            verify_selection(&store, &sender, &selected, 11001).is_err(),
            "substituted {name}"
        );
        selected.objects.insert(name.into(), original);
    }
    let original = selected.objects.remove("supervisor_config").unwrap();
    let mut cfg = lab_core::decode_record_json(&store.read(&original.sha256).unwrap()).unwrap();
    cfg["draw_release_sha256"] = json!(tiny_release::MIXED_TRAIN);
    let altered = record(&cfg).unwrap();
    let mut rebound = sender.clone();
    rebound["supervisor_sha256"] = json!(hash(&altered));
    put(&store, &mut selected.objects, "supervisor_config", &altered).unwrap();
    assert!(verify_selection(&store, &rebound, &selected, 11001).is_err());
    selected
        .objects
        .insert("supervisor_config".into(), original);
    put(&store, &mut selected.objects, "live_admission", b"latest").unwrap();
    assert!(verify_selection(&store, &sender, &selected, 11001).is_err());
}

#[path = "activation_mixed_preflight_tests.rs"]
mod preflight_tests;

#[test]
#[ignore="requires retained bounded mixed corpus, reads source bytes only"]
fn owned_fixture_corpus_builder_retains_exact_audited_originals(){
    let episode=PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_EPISODE").unwrap());
    let source=PathBuf::from(std::env::var_os("ONESESH_MIXED_ARCHIVE_SOURCES").unwrap());
    let temp=tempfile::tempdir().unwrap();let archive=ArchiveStore::create(&temp.path().join("objects")).unwrap();
    let work=temp.path().join("work");fs::create_dir(&work).unwrap();
    let (sender,selection)=crate::activation::retained_mixed_fixture_corpus(&archive,&episode,&source,&work).unwrap();
    audit(&archive,&sender,&selection,11001).unwrap();
    let parsed=crate::tiny_release::MixedSenderConfig::parse(&sender).unwrap();assert_eq!(parsed.work_root,work);
    assert_eq!(parsed.target_evidence_sha256,hash(&selection));
}

#[test]
#[ignore = "requires retained policy image build and mixed-worker originals"]
fn policy_worker_archive_verifies_actual_build_originals() {
    let root = PathBuf::from(std::env::var_os("ONESESH_POLICY_ARCHIVE_WORKSPACE").unwrap());
    let alpha = root.join("work/research-lab-alpha");
    let episode = alpha.join("supervised-episode-20261104");
    let successor = alpha.join("cloud-loop-integration-20261111");
    let sources = root.join("research-lab/src/research_lab");
    let tmp = tempfile::tempdir().unwrap();
    let store = ArchiveStore::create(&tmp.path().join("objects")).unwrap();
    let (mut sender, mut selected) = build(&store, &episode, &sources);
    let descriptors = fs::read(successor.join("TINY_POLICY_RELEASES.json")).unwrap();
    let releases: Value = serde_json::from_slice(&descriptors).unwrap();
    sender["schema_version"] = json!(4);
    sender["profile"] = json!(tiny_release::POLICY_SENDER_PROFILE);
    sender["image_id"] = json!(tiny_release::POLICY_IMAGE);
    sender["training_release"] = releases["training"].clone();
    sender["draw_release"] = releases["draw"].clone();
    let config = record(&json!({
        "schema_version":2,"profile":"fixed_policy_tiny_host_supervisor_v1","peer_uid":11001,
        "image_id":tiny_release::POLICY_IMAGE,"training_release_sha256":tiny_release::POLICY_TRAIN,
        "draw_release_sha256":tiny_release::POLICY_DRAW,
        "docker_client_sha256":"adbc67ecdc2cd2d350c01a5964a205bd81470b485aba1fb90c2f559de9e4584f"
    })).unwrap();
    sender["supervisor_sha256"] = json!(hash(&config));
    for (name, file) in [
        ("manifest", "tiny-policy-image-manifest"),
        ("image_config", "tiny-policy-image-config"),
        ("policy_bridge_overlay", "tiny-policy-image-overlay.tar"),
    ] {
        selected.objects.remove(name);
        put(&store, &mut selected.objects, name, &fs::read(successor.join(file)).unwrap()).unwrap();
    }
    selected.objects.remove("supervisor_config");
    put(&store, &mut selected.objects, "supervisor_config", &config).unwrap();
    verify_selection(&store, &sender, &selected, 11001).unwrap();
    selected.objects.remove("policy_bridge_overlay");
    assert!(verify_selection(&store, &sender, &selected, 11001).is_err());
}
