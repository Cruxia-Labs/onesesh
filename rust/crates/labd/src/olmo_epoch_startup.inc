// Included by labd's Linux manager-input reader. Nothing in this module is routable over HTTP.
const PREDECESSOR_CLOSURE: &str = "3f3ad475e099aa9579a63db1128d45e5e356c5dc1f014f0ce01b79a70d477d97";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochAuthority {
    schema: String,
    owner_grant_sha256: String,
    closed_window_sha256: String,
    role_window_sha256: String,
}
fn epoch_authority(bytes: &[u8], role_sha: &str) -> Result<String, LabError> {
    let value = lab_core::decode_record_json(bytes)?;
    if lab_core::canonical_record_bytes(&value)? != bytes { return Err(invalid()); }
    let authority: EpochAuthority = serde_json::from_value(value).map_err(|_| invalid())?;
    if authority.schema != "olmo-1441-owner-grant-ref/1"
        || authority.owner_grant_sha256 != lab_store::replacement_storage::CampaignWindowEpoch::OWNER_GRANT
        || authority.closed_window_sha256 != PREDECESSOR_CLOSURE
        || authority.role_window_sha256 != role_sha { return Err(invalid()); }
    Ok(authority.owner_grant_sha256)
}
fn epoch_store_shape(value: &serde_json::Value, successor: bool) -> Result<(), LabError> {
    match (successor, value["schema"].as_str(), value.get("successor_epoch")) {
        (false, Some("olmo-gpu-campaign-replacement-store/1"), None) => Ok(()),
        (true, Some("olmo-gpu-campaign-replacement-store/2"), Some(e)) if e.is_object() => Ok(()),
        _ => Err(invalid()),
    }
}
fn load_epoch_grant(
    epoch: Option<&lab_store::replacement_storage::CampaignWindowEpoch>,
    authority: Option<&Pin>, role: &lab_store::activation::FilePin,
) -> Result<Option<String>, LabError> {
    match (epoch, authority) {
        (None, None) => Ok(None),
        (Some(epoch), Some(pin)) => {
            let grant = epoch_authority(&pin.manager_read(2048)?, &role.sha256)?;
            let bytes = Pin { path: role.path.clone(), sha256: role.sha256.clone() }.manager_read(16384)?;
            let raw = lab_core::decode_record_json(&bytes)?;
            if lab_core::canonical_record_bytes(&raw)? != bytes { return Err(invalid()); }
            let window = serde_json::from_value(raw).map_err(|_| invalid())?;
            epoch.bind_manager_window(&window, &role.sha256, &grant)?;
            Ok(Some(grant))
        }
        _ => Err(invalid()),
    }
}

#[cfg(test)]
mod epoch_startup_tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn manager_selects_one_schema_pair_and_only_the_retained_owner_authorization() {
        use lab_store::replacement_storage::CampaignWindowEpoch;
        let binding=json!({"path":"/manager/file","sha256":"a".repeat(64)});
        let mut config=json!({"schema":"olmo-supervised-systemd-startup/3","replacement_store":binding,
            "replacement_role_window":binding,"lightsail_report_host":binding,"lightsail_translation":{}});
        assert_eq!(check_destination_schema(&config).unwrap(),Destination::Replacement);
        let store=json!({"schema":"olmo-gpu-campaign-replacement-store/1"});
        epoch_store_shape(&store,false).unwrap();
        assert!(epoch_store_shape(&store,true).is_err());
        config["successor_authority"]=binding.clone();
        assert!(check_destination_schema(&config).is_err());
        config["schema"]=json!("olmo-supervised-systemd-startup/4");
        assert_eq!(check_destination_schema(&config).unwrap(),Destination::Successor);
        config["successor_authority"]=serde_json::Value::Null;
        assert!(check_destination_schema(&config).is_err());
        let mut store=json!({"schema":"olmo-gpu-campaign-replacement-store/2","successor_epoch":{}});
        epoch_store_shape(&store,true).unwrap();
        assert!(epoch_store_shape(&store,false).is_err());
        store["successor_epoch"]=serde_json::Value::Null;
        assert!(epoch_store_shape(&store,true).is_err());
        store["schema"]=json!("olmo-gpu-campaign-replacement-store/1");
        assert!(epoch_store_shape(&store,false).is_err());
        let role="f".repeat(64);
        let authority=json!({"schema":"olmo-1441-owner-grant-ref/1","owner_grant_sha256":CampaignWindowEpoch::OWNER_GRANT,
            "closed_window_sha256":PREDECESSOR_CLOSURE,"role_window_sha256":role});
        let encode=|v:&serde_json::Value|lab_core::canonical_record_bytes(v).unwrap();
        assert_eq!(epoch_authority(&encode(&authority),&role).unwrap(),CampaignWindowEpoch::OWNER_GRANT);
        for key in ["owner_grant_sha256","role_window_sha256","closed_window_sha256","schema"] {
            let mut other=authority.clone();other[key]=json!("0".repeat(64));assert!(epoch_authority(&encode(&other),&role).is_err());
        }
        let mut spaced=encode(&authority);spaced.push(b'\n');assert!(epoch_authority(&spaced,&role).is_err());
    }
}

#[cfg(test)]
mod epoch_manager_file_tests {
    use super::*;
    use serde_json::json;
    use std::os::unix::fs::PermissionsExt;
    #[test]
    fn immutable_manager_files_bind_the_exact_grant_and_window_times() {
        use lab_store::replacement_storage::CampaignWindowEpoch;
        let dir=tempfile::tempdir_in("/epoch-test").unwrap();
        let stage=|name:&str,value:&serde_json::Value| {
            let path=dir.path().join(name);
            let bytes=lab_core::canonical_record_bytes(value).unwrap();
            std::fs::write(&path,&bytes).unwrap();
            std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o444)).unwrap();
            Pin{path,sha256:sagrada_lab::sha256(&bytes)}
        };
        let fixture:serde_json::Value=serde_json::from_slice(include_bytes!(
            "../../lab-store/src/replacement_storage/cloud_fence_generated.json")).unwrap();
        let mut window=fixture["window"].clone();
        let act="b9b45db223c8c8ed869a7f76aa77ce0a893634fe3f751f9c28b40566bf5d73e1";
        window["schema"]=json!("olmo-replacement-role-window/1");
        window["activation_sha256"]=json!(act);
        let pin=stage("role",&window);
        let role=lab_store::activation::FilePin {path:pin.path,sha256:pin.sha256};
        let record=json!({"schema":"olmo-1441-owner-grant-ref/1","owner_grant_sha256":CampaignWindowEpoch::OWNER_GRANT,
            "closed_window_sha256":PREDECESSOR_CLOSURE,"role_window_sha256":role.sha256});
        let grant=stage("grant",&record);
        let spec=json!({"schema":"olmo-closed-1441-successor/1","activation_sha256":act,
            "campaign_sha256":"a3bf5ba54513426b849b86958480695da6b32a0540845f1b231e7a2565fccac6",
            "closed_head":"363c45332424caac0d1360be0af8834af27060318395e443456f60c3eef8938e",
            "forensic_receipt_sha256":"95b495a7122cb41675543ac96a837a46ff817402bad5c927cd2500ff279a999e",
            "owner_grant_sha256":CampaignWindowEpoch::OWNER_GRANT,"role_window_sha256":role.sha256,
            "start_unix_seconds":window["valid_from_unix_seconds"],"end_unix_seconds":window["valid_until_unix_seconds"]});
        let epoch=serde_json::from_value::<CampaignWindowEpoch>(spec.clone()).unwrap();
        assert_eq!(load_epoch_grant(Some(&epoch),Some(&grant),&role).unwrap().unwrap(),CampaignWindowEpoch::OWNER_GRANT);
        assert!(load_epoch_grant(None, None,&role).unwrap().is_none());
        assert!(load_epoch_grant(Some(&epoch),None,&role).is_err());
        for change in ["start_unix_seconds","end_unix_seconds"] {
            let mut shorter=spec.clone();shorter[change]=json!(shorter[change].as_u64().unwrap()+1);
            let other=serde_json::from_value::<CampaignWindowEpoch>(shorter).unwrap();
            assert!(load_epoch_grant(Some(&other),Some(&grant),&role).is_err());
        }
        std::fs::set_permissions(&grant.path,std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(load_epoch_grant(Some(&epoch),Some(&grant),&role).is_err());
    }
}
