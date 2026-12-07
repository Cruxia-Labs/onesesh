use lab_context::{
    compile, Error, Group, Input, Material, SourceMessage, MAX_BINDINGS_BYTES, MAX_MATERIALS,
    MAX_MESSAGES, MAX_REQUEST_BYTES, MAX_SOURCE_BYTES, SYSTEM_INSTRUCTION,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}
fn fixture() -> Input {
    serde_json::from_slice(include_bytes!("../fixtures/input.json")).unwrap()
}
fn json_bytes(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}
fn selected_content(input: &Input) -> String {
    input
        .inventory
        .iter()
        .find(|material| material.id == "source-a")
        .unwrap()
        .content
        .clone()
        .unwrap()
}

#[test]
fn exact_bytes_match_existing_provider_adapter_preparation_for_both_families() {
    for (route, expected, index) in [
        (
            "anthropic_direct",
            include_bytes!("../fixtures/fable-request.json").as_slice(),
            0,
        ),
        (
            "openrouter_inferencenet",
            include_bytes!("../fixtures/kimi-request.json").as_slice(),
            1,
        ),
    ] {
        let mut input = fixture();
        input.route = route.into();
        let original = input.clone();
        let prepared = compile(input).unwrap();
        assert_eq!(prepared.request_bytes, expected);
        assert_eq!(prepared.request_sha256, digest(expected));
        assert_eq!(prepared.manifest_sha256, digest(&prepared.manifest_bytes));
        let body = json_bytes(&prepared.request_bytes);
        let manifest = json_bytes(&prepared.manifest_bytes);
        assert_eq!(body["max_tokens"], original.max_output_tokens);
        assert_eq!(body["stream"], false);
        assert!(body.get("tools").is_none());
        assert_eq!(body["messages"][index]["role"], "user");
        let envelope: Value =
            serde_json::from_str(body["messages"][index]["content"].as_str().unwrap()).unwrap();
        assert_eq!(
            envelope["owner_messages"].as_array().unwrap().len(),
            original.messages.len()
        );
        for (position, source) in original.messages.iter().enumerate() {
            assert_eq!(envelope["owner_messages"][position]["text"], source.text);
        }
        assert_eq!(
            envelope["materials"][0]["content"],
            selected_content(&original)
        );
        assert_eq!(manifest["bindings"], original.bindings);
        assert_eq!(manifest["prepared"], true);
        for key in ["delivered", "dispatch_authorized", "live_qualified"] {
            assert_eq!(manifest[key], false);
        }
        assert_eq!(manifest["coverage"]["hidden_provider_state_access"], false);
        assert_eq!(
            manifest["coverage"]["provider_continuation_transferred"],
            false
        );
        assert_eq!(
            manifest["coverage"]["inventory_is_complete_lab_corpus"],
            false
        );
        if index == 1 {
            assert_eq!(
                body["messages"][0],
                json!({"role":"system","content":SYSTEM_INSTRUCTION})
            );
            assert_eq!(
                body["provider"],
                json!({"only":["InferenceNet"],"allow_fallbacks":false,"require_parameters":true,"data_collection":"deny"})
            );
            assert!(body.get("system").is_none());
        } else {
            assert_eq!(body["system"], SYSTEM_INSTRUCTION);
            assert!(body.get("provider").is_none());
            assert_eq!(body["messages"].as_array().unwrap().len(), 1);
        }
    }
}

#[test]
fn exact_unicode_originals_have_one_owned_occurrence_and_measured_encoded_sizes() {
    let input = fixture();
    let prepared = compile(input.clone()).unwrap();
    let body = json_bytes(&prepared.request_bytes);
    let envelope: Value =
        serde_json::from_str(body["messages"][0]["content"].as_str().unwrap()).unwrap();
    let manifest = json_bytes(&prepared.manifest_bytes);
    let mut total = 0;
    for (index, message) in input.messages.iter().enumerate() {
        let item = &manifest["owner_messages"][index];
        total += message.text.len();
        assert_eq!(item["sha256"], digest(message.text.as_bytes()));
        assert_eq!(item["original_source_bytes"], message.text.len());
        let occurrences = item["occurrences"].as_array().unwrap();
        assert_eq!(occurrences.len(), 1);
        assert_eq!(occurrences[0]["message_index"], 0);
        assert_eq!(
            occurrences[0]["content_jsonpath"],
            format!("$.owner_messages[{index}].text")
        );
        assert_eq!(
            occurrences[0]["encoded_value_bytes"],
            serde_json::to_vec(&message.text).unwrap().len()
        );
        assert_eq!(
            envelope["owner_messages"][index]["text"]
                .as_str()
                .unwrap()
                .as_bytes(),
            message.text.as_bytes()
        );
    }
    for material in input.inventory.iter().filter(|item| item.content.is_some()) {
        total += material.content.as_ref().unwrap().len();
        let item = manifest["inventory"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["id"] == material.id)
            .unwrap();
        let occurrences = item["occurrences"].as_array().unwrap();
        assert_eq!(occurrences.len(), 1);
        assert_eq!(
            occurrences[0]["encoded_value_bytes"],
            serde_json::to_vec(material.content.as_ref().unwrap())
                .unwrap()
                .len()
        );
        assert!(occurrences[0]["encoded_value_bytes"].as_u64().unwrap() > material.source_bytes);
    }
    assert_eq!(manifest["source_bytes"], total);
    // The original scientific JSON is not parsed/re-serialized as numerical state.
    assert!(envelope["materials"][0]["content"]
        .as_str()
        .unwrap()
        .contains("0.125"));
    assert_ne!(prepared.request_bytes.len(), total);
}

#[test]
fn omitted_bodies_are_absent_and_reasons_and_policy_order_are_explicit() {
    let mut input = fixture();
    let original = compile(input.clone()).unwrap();
    input.ordered_ids.reverse();
    let reversed = compile(input.clone()).unwrap();
    assert_ne!(original.request_sha256, reversed.request_sha256);
    let body = json_bytes(&reversed.request_bytes);
    let manifest = json_bytes(&reversed.manifest_bytes);
    let envelope: Value =
        serde_json::from_str(body["messages"][0]["content"].as_str().unwrap()).unwrap();
    assert_eq!(envelope["materials"][0]["id"], input.ordered_ids[0]);
    assert_eq!(manifest["policy"]["ordered_ids"], json!(input.ordered_ids));
    assert_eq!(manifest["policy"]["pinned_ids"], json!(input.pinned_ids));
    let inventory = manifest["inventory"].as_array().unwrap();
    for (id, reason) in [
        ("source-b", "explicitly_excluded"),
        ("source-d", "not_selected"),
    ] {
        let item = inventory.iter().find(|item| item["id"] == id).unwrap();
        assert_eq!(item["available"], true);
        assert_eq!(item["content_supplied"], false);
        assert_eq!(item["selected"], false);
        assert_eq!(item["omission_reason"], reason);
        assert!(item["occurrences"].as_array().unwrap().is_empty());
    }
    assert!(!String::from_utf8(reversed.request_bytes)
        .unwrap()
        .contains("OMITTED_BODY_CANARY"));
    assert!(!String::from_utf8(reversed.manifest_bytes)
        .unwrap()
        .contains("OMITTED_BODY_CANARY"));
}

#[test]
fn empty_material_selection_preserves_every_message_without_silent_retrieval() {
    let mut input = fixture();
    input.ordered_ids.clear();
    input.pinned_ids.clear();
    for item in &mut input.inventory {
        item.content = None;
    }
    let prepared = compile(input).unwrap();
    let body = json_bytes(&prepared.request_bytes);
    let envelope: Value =
        serde_json::from_str(body["messages"][0]["content"].as_str().unwrap()).unwrap();
    assert!(envelope["materials"].as_array().unwrap().is_empty());
    assert_eq!(envelope["owner_messages"].as_array().unwrap().len(), 2);
    assert!(json_bytes(&prepared.manifest_bytes)["inventory"]
        .as_array()
        .unwrap()
        .iter()
        .all(|item| item["selected"] == false));
}

#[test]
fn changed_selected_hash_size_missing_body_or_unrequested_body_is_rejected() {
    for variant in 0..5 {
        let mut input = fixture();
        match variant {
            0 => input.inventory[0].sha256 = "f".repeat(64),
            1 => input.inventory[0].source_bytes += 1,
            2 => input.inventory[0].content = None,
            3 => input.inventory[1].content = Some("OMITTED_BODY_CANARY".into()),
            4 => input.inventory[0].content.as_mut().unwrap().push('!'),
            _ => unreachable!(),
        }
        assert!(compile(input).is_err());
    }
}

#[test]
fn policy_ids_are_known_unique_and_pins_and_exclusions_cannot_contradict_selection() {
    for variant in 0..8 {
        let mut input = fixture();
        match variant {
            0 => input.ordered_ids.push("unknown".into()),
            1 => input.ordered_ids.push(input.ordered_ids[0].clone()),
            2 => input.pinned_ids = vec!["source-b".into()],
            3 => input.excluded_ids.push("source-a".into()),
            4 => input.pinned_ids.push(input.pinned_ids[0].clone()),
            5 => input.excluded_ids.push(input.excluded_ids[0].clone()),
            6 => input.inventory.push(input.inventory[0].clone()),
            7 => input.messages.push(input.messages[0].clone()),
            _ => unreachable!(),
        }
        assert!(compile(input).is_err());
    }
}

#[test]
fn source_limit_is_exact_in_utf8_and_never_truncates() {
    let mut input = fixture();
    let exact = input
        .messages
        .iter()
        .map(|item| item.text.len() as u64)
        .sum::<u64>()
        + input
            .inventory
            .iter()
            .filter_map(|item| item.content.as_ref())
            .map(|text| text.len() as u64)
            .sum::<u64>();
    input.max_source_bytes = exact;
    assert!(compile(input.clone()).is_ok());
    input.max_source_bytes = exact - 1;
    assert_eq!(compile(input), Err(Error::BoundExceeded("source bytes")));
}

#[test]
fn escaped_body_limit_is_checked_separately_from_original_source_bound() {
    let mut input = fixture();
    input.inventory.clear();
    input.ordered_ids.clear();
    input.pinned_ids.clear();
    input.excluded_ids.clear();
    input.messages = vec![SourceMessage {
        message_id: "large".into(),
        text: "\0".repeat(MAX_SOURCE_BYTES as usize),
    }];
    input.max_source_bytes = MAX_SOURCE_BYTES;
    assert_eq!(
        compile(input),
        Err(Error::BoundExceeded("encoded JSON bytes"))
    );
    assert_eq!(MAX_REQUEST_BYTES, 4 * 1024 * 1024);
}

#[test]
fn bindings_are_exact_manifest_only_bounded_integer_records() {
    let mut input = fixture();
    input.bindings =
        json!({"private_binding_marker":"store-metadata-not-provider-context","version":3});
    let compiled = compile(input.clone()).unwrap();
    assert_eq!(
        json_bytes(&compiled.manifest_bytes)["bindings"],
        input.bindings
    );
    assert!(!String::from_utf8(compiled.request_bytes)
        .unwrap()
        .contains("store-metadata-not-provider-context"));
    input.bindings = json!({"not_integer_metadata":0.125});
    assert!(compile(input.clone()).is_err());
    input.bindings = json!({"oversized":"x".repeat(MAX_BINDINGS_BYTES)});
    assert_eq!(compile(input), Err(Error::BoundExceeded("bindings")));
}

#[test]
fn unsupported_routes_invalid_ids_and_count_limits_fail_without_substitution() {
    for variant in 0..8 {
        let mut input = fixture();
        match variant {
            0 => input.route = "another-family".into(),
            1 => input.schema_version = 2,
            2 => input.context_id = "../context".into(),
            3 => input.max_output_tokens = 0,
            4 => input.max_output_tokens = 65537,
            5 => input.max_source_bytes = MAX_SOURCE_BYTES + 1,
            6 => input.messages.clear(),
            7 => input.inventory[0].sha256 = "A".repeat(64),
            _ => unreachable!(),
        }
        assert!(compile(input).is_err());
    }
    let mut input = fixture();
    input.messages = (0..=MAX_MESSAGES)
        .map(|index| SourceMessage {
            message_id: format!("m{index}"),
            text: "hello".into(),
        })
        .collect();
    assert!(compile(input).is_err());
    let mut input = fixture();
    input.inventory = (0..=MAX_MATERIALS)
        .map(|index| Material {
            id: format!("item{index}"),
            group: Group::Evidence,
            sha256: digest(b"not loaded"),
            source_bytes: 10,
            content: None,
        })
        .collect();
    assert_eq!(compile(input), Err(Error::BoundExceeded("inventory")));
}

#[test]
fn deterministic_compilation_and_serde_reject_unknown_hidden_state_fields() {
    let input = fixture();
    assert_eq!(
        compile(input.clone()).unwrap(),
        compile(input.clone()).unwrap()
    );
    let mut value = serde_json::to_value(input).unwrap();
    value["private_continuation"] = json!({"opaque":"never accepted"});
    assert!(serde_json::from_value::<Input>(value).is_err());
}

#[test]
fn store_material_namespaces_have_fixed_groups_without_relaxing_message_ids() {
    let mut input = fixture();
    input.inventory[0].id = "grant:g1".into();
    input.ordered_ids[0] = "grant:g1".into();
    input.pinned_ids[0] = "grant:g1".into();
    assert!(compile(input.clone()).is_ok());
    input.inventory[0].group = Group::Assumptions;
    assert!(compile(input).is_err());
    let mut input = fixture();
    input.inventory[0].id = "scientific_head".into();
    input.inventory[0].group = Group::PriorWork;
    input.ordered_ids[0] = "scientific_head".into();
    input.pinned_ids[0] = "scientific_head".into();
    assert!(compile(input.clone()).is_ok());
    input.inventory[0].group = Group::Evidence;
    assert!(compile(input).is_err());
    let mut input = fixture();
    input.messages[0].message_id = "message:unqualified".into();
    assert!(compile(input).is_err());
}
