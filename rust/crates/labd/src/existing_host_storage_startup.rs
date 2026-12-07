//! Explicit selection of a protected three-root resource configuration.
//! This loads data for fresh acquisition, never a ResourceProof or authority.
use lab_core::LabError;
use std::collections::BTreeMap;

pub const PATH: &str = "--existing-host-storage-v3";
pub const SHA256: &str = "--existing-host-storage-v3-sha256";
pub const CLIENT: &str = "--existing-host-collector-client";
pub const WORKSPACE_ROOT: &str = "--existing-host-workspace-root";

pub struct Selection<'a> {
    pub path:&'a str,
    pub digest:&'a str,
    pub client:&'a str,
    pub workspace_root:Option<&'a str>,
}

/// Validate before opening startup inputs. Old service selections remain
/// unchanged; there is no implicit path, upgrade or live fallback.
pub fn selected<'a>(mode: &str, fields: &'a BTreeMap<String, String>)
    -> Result<Option<Selection<'a>>, LabError>
{
    let workspace_root=fields.get(WORKSPACE_ROOT).map(String::as_str);
    let (path, digest, client) = match (fields.get(PATH), fields.get(SHA256), fields.get(CLIENT)) {
        (None, None, None) if workspace_root.is_none() => return Ok(None),
        (Some(path), Some(digest), Some(client)) => (path, digest, client),
        _ => return Err(LabError::Invalid("existing-host storage selection requires path, digest and protected collector client together".into())),
    };
    if mode != "serve"
        || !fields.contains_key(crate::database_capacity_startup::ARGUMENT)
        || !fields.contains_key(crate::database_capacity_startup::CANONICAL_ARGUMENT)
        || ["--sandbox-worker-config", "--worker-tls-config", "--sandbox-systemd-startup",
            "--sandbox-systemd-administrative-selector", "--provisioning-systemd-startup"]
            .iter().any(|key| fields.contains_key(*key))
    {
        return Err(LabError::Invalid("existing-host storage requires ordinary serve and pinned canonical storage".into()));
    }
    if workspace_root.is_some()&&["--provider-config",labd::provider_workspace::GEOMETRY_ARGUMENT,
        labd::provider_workspace::HASH_ARGUMENT].iter().any(|key|fields.contains_key(*key)) {
        return Err(LabError::Invalid("inspection workspace root cannot be combined with a provider workspace selection".into()));
    }
    for selected in [Some(path.as_str()),Some(client.as_str()),workspace_root].into_iter().flatten() {
        let path_value = std::path::Path::new(selected);
        if !path_value.is_absolute() || !path_value.components().all(|part|
            matches!(part, std::path::Component::RootDir | std::path::Component::Normal(_)))
        {
            return Err(LabError::Invalid("existing-host inspection paths must be absolute and resolved".into()));
        }
    }
    lab_core::validate_digest(digest)?;
    Ok(Some(Selection {path,digest,client,workspace_root}))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fields() -> BTreeMap<String,String> {
        BTreeMap::from([
            (PATH.into(),"/must-not-open/resource-v3.json".into()), (SHA256.into(),"a".repeat(64)),
            (CLIENT.into(),"/must-not-open/collector.json".into()),
            (crate::database_capacity_startup::ARGUMENT.into(),"b".repeat(64)),
            (crate::database_capacity_startup::CANONICAL_ARGUMENT.into(),"c".repeat(64)),
        ])
    }
    #[test]
    fn selection_is_explicit_and_closed_before_any_file_open() {
        assert!(selected("serve",&BTreeMap::new()).unwrap().is_none());
        assert!(selected("serve",&fields()).unwrap().is_some());
        for key in [PATH,SHA256,CLIENT,crate::database_capacity_startup::ARGUMENT,
            crate::database_capacity_startup::CANONICAL_ARGUMENT] {
            let mut missing=fields(); missing.remove(key);
            assert!(selected("serve",&missing).is_err(),"{key}");
        }
        for mode in ["init", "provider-workspace-control-v1", "administrative-registry-owner-v1"] {
            assert!(selected(mode,&fields()).is_err(),"{mode}");
        }
        for key in ["--sandbox-worker-config", "--worker-tls-config", "--sandbox-systemd-startup",
            "--sandbox-systemd-administrative-selector", "--provisioning-systemd-startup"] {
            let mut mixed=fields(); mixed.insert(key.into(),"must-not-open".into());
            assert!(selected("serve",&mixed).is_err(),"{key}");
        }
        for field in [PATH, CLIENT] {
            for path in ["relative", "/allowed/../other"] {
                let mut changed=fields(); changed.insert(field.into(),path.into());
                assert!(selected("serve",&changed).is_err());
            }
        }
        let mut changed=fields(); changed.insert(SHA256.into(),"unknown".into());
        assert!(selected("serve",&changed).is_err());
        let mut operational=fields();
        operational.insert("--activation-config".into(),"/must-not-open/activation".into());
        assert!(selected("serve",&operational).unwrap().is_some());
    }
    #[test]
    fn explicit_workspace_requires_full_inspection_and_excludes_a_second_guard() {
        let mut selected_fields=fields();selected_fields.insert(WORKSPACE_ROOT.into(),"/must-not-open/workspace".into());
        let selection=selected("serve",&selected_fields).unwrap().unwrap();
        assert_eq!(selection.workspace_root,Some("/must-not-open/workspace"));
        assert!(selected("serve",&BTreeMap::from([(WORKSPACE_ROOT.into(),"/must-not-open/workspace".into())])).is_err());
        for key in [PATH,SHA256,CLIENT,crate::database_capacity_startup::ARGUMENT,crate::database_capacity_startup::CANONICAL_ARGUMENT] {
            let mut missing=selected_fields.clone();missing.remove(key);assert!(selected("serve",&missing).is_err(),"{key}");
        }
        for key in ["--provider-config",labd::provider_workspace::GEOMETRY_ARGUMENT,labd::provider_workspace::HASH_ARGUMENT] {
            let mut conflict=selected_fields.clone();conflict.insert(key.into(),"must-not-open".into());
            assert!(selected("serve",&conflict).is_err(),"{key}");
        }
        for path in ["relative","/workspace/../other"] {
            let mut bad=selected_fields.clone();bad.insert(WORKSPACE_ROOT.into(),path.into());assert!(selected("serve",&bad).is_err());
        }
        for mode in ["init","info","verify","provider-workspace-control-v1"] {assert!(selected(mode,&selected_fields).is_err());}
    }
}
