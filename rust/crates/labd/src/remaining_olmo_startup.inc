#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RemainingSelection {
    schema: String,
    original_role_window: lab_store::activation::FilePin,
    owner_authorization: lab_store::activation::FilePin,
    opening: lab_core::olmo_funding::Opening,
}
fn remaining_selection(pin:&Pin, role:&lab_store::activation::FilePin)
    -> Result<(lab_store::activation::FilePin, lab_store::replacement_storage::RemainingAuthority),LabError>
{
    let raw=pin.manager_read(16384)?;
    let value=lab_core::decode_record_json(&raw)?;
    if lab_core::canonical_record_bytes(&value)? != raw { return Err(invalid()); }
    let selected: RemainingSelection=serde_json::from_value(value).map_err(|_|invalid())?;
    let expected = if selected.opening.prior_four_role_opening().is_some() {
        "olmo-claimed-parent-manager-selection/1"
    } else { "olmo-four-role-manager-selection/1" };
    if selected.schema != expected
        || selected.original_role_window.sha256 == role.sha256 { return Err(invalid()); }
    let authority=lab_store::replacement_storage::RemainingAuthority::load(selected.opening,&selected.owner_authorization,role)?;
    Ok((selected.original_role_window,authority))
}
#[cfg(test)]
mod remaining_epoch_schema_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn remaining_epoch_requires_separate_current_and_historical_authority() {
        let p=json!({"path":"/manager/generated","sha256":"a".repeat(64)});
        let v=json!({"schema":"olmo-supervised-systemd-startup/5","remaining_selection":p,"successor_authority":p,
            "replacement_store":p,"replacement_role_window":p,"lightsail_report_host":p,"lightsail_translation":{}});
        assert_eq!(check_destination_schema(&v).unwrap(),Destination::Remaining);
        for key in ["remaining_selection","successor_authority","replacement_store","replacement_role_window","lightsail_report_host"] {
            let mut invalid=v.clone();invalid.as_object_mut().unwrap().remove(key);
            assert!(check_destination_schema(&invalid).is_err());
        }
        let mut old=v.clone();old["schema"]=json!("olmo-supervised-systemd-startup/4");
        assert!(check_destination_schema(&old).is_err());
        old.as_object_mut().unwrap().remove("remaining_selection");
        assert_eq!(check_destination_schema(&old).unwrap(),Destination::Successor);
    }
}
