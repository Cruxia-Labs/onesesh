use serde_json::{json, Value};

/// Only the scientific child's measured identity can satisfy CPU qualification.
pub(super) fn scientific_identity_matches(report: &Value) -> bool {
    let expected = json!({
        "uids": [10001, 10001, 10001], "gids": [10001, 10001, 10001],
        "groups": [], "group_count": 0,
        "NoNewPrivs": 1, "get_no_new_privs": 1,
        "CapInh": 0, "CapPrm": 0, "CapEff": 0, "CapAmb": 0
    });
    let expected_checks = json!({
        "uids": true, "gids": true, "group_count": true,
        "NoNewPrivs": true, "get_no_new_privs": true,
        "CapInh": true, "CapPrm": true, "CapEff": true, "CapAmb": true
    });
    report["fields"] == expected && report["checks"] == expected_checks
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verified_child_fields_are_independent_of_the_old_drop_diagnostic() {
        let fixture: Value = serde_json::from_slice(include_bytes!("identity_fixture.json")).unwrap();
        let mut child = fixture["inheritable_fixture"]["corrected"].clone();
        let prior = &fixture["inheritable_fixture"]["original"];
        child["legacy_drop_fields"] = prior["fields"].clone();
        assert!(scientific_identity_matches(&child));
        assert!(!scientific_identity_matches(prior));
        for name in ["CapInh", "CapPrm", "CapEff", "CapAmb", "uids", "gids", "groups",
                     "group_count", "NoNewPrivs", "get_no_new_privs"] {
            let mut changed = child.clone();
            changed["fields"][name] = Value::Null;
            assert!(!scientific_identity_matches(&changed), "{name}");
        }
        let mut mismatched = child.clone();
        mismatched["fields"]["CapInh"] = json!(1);
        assert!(!scientific_identity_matches(&mismatched));
        child["checks"]["get_no_new_privs"] = json!(false);
        assert!(!scientific_identity_matches(&child));
    }
}
