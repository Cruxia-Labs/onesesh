//! Explicit local installation only. Never opens a Store, constructs a provider
//! adapter or starts a listener. Preparation does not activate an operating plan.
use lab_core::LabError;
use labd::provider_workspace::{Capacity, GEOMETRY_ARGUMENT, HASH_ARGUMENT};
use std::{collections::BTreeMap, path::{Component, Path}};

pub const MODE: &str = "provider-workspace-control-v1";
pub const ACTION: &str = "--workspace-action";
pub const ROOT: &str = "--workspace-root";
pub const ADAPTER: &str = "--workspace-adapter-release";
pub const LAYOUT: &str = "--workspace-layout";
pub const LAYOUT_HASH: &str = "--workspace-layout-sha256";
pub const EXTRA_KEYS: [&str; 5] = [ACTION, ROOT, ADAPTER,LAYOUT,LAYOUT_HASH];

fn refuse() -> LabError { LabError::Invalid("provider workspace control selection refused".into()) }
fn path(value: &str) -> bool {
    Path::new(value).is_absolute() && Path::new(value).components()
        .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}
pub fn validate(mode: &str, fields: &BTreeMap<String,String>) -> Result<(),LabError> {
    if mode != MODE {
        return if EXTRA_KEYS.iter().any(|k| fields.contains_key(*k)) {Err(refuse())} else {Ok(())};
    }
    let action=fields.get(ACTION).map(String::as_str).ok_or_else(refuse)?;
    let keys: &[&str] = match action {
        "prepare" => &[ACTION,ROOT],
        "initialize-mapped-v2" => &[ACTION,ROOT,GEOMETRY_ARGUMENT,HASH_ARGUMENT,"--generation",ADAPTER,LAYOUT,LAYOUT_HASH],
        "initialize" | "inspect" => &[ACTION,ROOT,GEOMETRY_ARGUMENT,HASH_ARGUMENT,"--generation",ADAPTER],
        _ => return Err(refuse()),
    };
    if fields.len()!=keys.len() || keys.iter().any(|k| !fields.contains_key(*k)) || !path(&fields[ROOT]) {
        return Err(refuse());
    }
    if action!="prepare" {
        if !path(&fields[GEOMETRY_ARGUMENT]) {return Err(refuse());}
        lab_core::validate_digest(&fields[HASH_ARGUMENT]).map_err(|_|refuse())?;
        lab_core::validate_id(&fields["--generation"]).map_err(|_|refuse())?;
        lab_core::validate_digest(&fields[ADAPTER]).map_err(|_|refuse())?;
    }
    if action=="initialize-mapped-v2" {
        if !path(&fields[LAYOUT]) {return Err(refuse())}
        lab_core::validate_digest(&fields[LAYOUT_HASH]).map_err(|_|refuse())?;
    }
    Ok(())
}
pub fn run(fields:&BTreeMap<String,String>)->Result<serde_json::Value,LabError>{
    validate(MODE,fields)?;
    // No socket-activation or service-startup context can turn this local
    // operation into an implicit service mode. No environment is modified.
    if ["LISTEN_PID","LISTEN_FDS","LISTEN_FDNAMES"].iter().any(|k|std::env::var_os(k).is_some()) {
        return Err(refuse());
    }
    let root=Path::new(&fields[ROOT]);
    match fields[ACTION].as_str() {
        "prepare" => {
            let before=Capacity::root_identity(root)?;
            let slot=Capacity::prepare_empty_journal(root)?;
            if Capacity::root_identity(root)?!=before {return Err(refuse());}
            Ok(serde_json::json!({"schema_version":1,"profile":"provider_workspace_prepared_v1",
                "root":before,"slot_journal":slot,"journal_payload_bytes":0,
                "initialized":false,"canonical_transition":false,"service_started":false,
                "execution_authority":false,"financial_authority":false,"physical_capacity_reserved":false}))
        },
        action => {
            let args=(root,Path::new(&fields[GEOMETRY_ARGUMENT]),fields[HASH_ARGUMENT].as_str(),
                fields["--generation"].as_str(),fields[ADAPTER].as_str());
            let status=if action=="initialize-mapped-v2" {
                Capacity::initialize_mapped_installed(args.0,args.1,args.2,args.3,args.4,Path::new(&fields[LAYOUT]),&fields[LAYOUT_HASH])?
            }else if action=="initialize" {
                Capacity::initialize_installed(args.0,args.1,args.2,args.3,args.4)?
            } else {Capacity::load(args.0,args.1,args.2,args.3,args.4)?.inspect()?};
            Ok(serde_json::json!({"schema_version":1,"profile":"provider_workspace_control_result_v1",
                "action":action,"status":status,"canonical_transition":false,"service_started":false,
                "execution_authority":false,"financial_authority":false,"physical_capacity_reserved":false}))
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fields(action:&str)->BTreeMap<String,String>{
        let mut f=BTreeMap::from([(ACTION.into(),action.into()),(ROOT.into(),"/generated/workspace".into())]);
        if action!="prepare" {f.extend([(GEOMETRY_ARGUMENT.into(),"/generated/geometry".into()),
            (HASH_ARGUMENT.into(),"a".repeat(64)),("--generation".into(),"generated".into()),
            (ADAPTER.into(),"b".repeat(64))]);}
        f
    }
    #[test]
    fn selections_are_explicit_and_cannot_mix_with_service_or_store(){
        for action in ["prepare","initialize","inspect"] {
            let base=fields(action);validate(MODE,&base).unwrap();
            for key in base.keys() {let mut f=base.clone();f.remove(key);assert!(validate(MODE,&f).is_err());}
            for key in ["--db","--token-file","--listen","--provider-config","--fixed-tiny-config"] {
                let mut f=base.clone();f.insert(key.into(),"unused".into());assert!(validate(MODE,&f).is_err());
            }
            for other in ["init","serve","install-archive-guard-v2"] {assert!(validate(other,&base).is_err());}
        }
        assert!(validate(MODE,&fields("reset")).is_err());
    }
    #[test]
    fn mapped_initialization_requires_explicit_layout_and_digest(){
        let mut f=fields("initialize");f.insert(ACTION.into(),"initialize-mapped-v2".into());
        assert!(validate(MODE,&f).is_err());f.insert(LAYOUT.into(),"/protected/layout.json".into());
        assert!(validate(MODE,&f).is_err());f.insert(LAYOUT_HASH.into(),"c".repeat(64));validate(MODE,&f).unwrap();
        f.insert(ACTION.into(),"initialize".into());assert!(validate(MODE,&f).is_err());
    }
    #[test]
    fn paths_and_identity_are_validated_before_file_access(){
        for bad in ["relative","/tmp/../target"] {
            let mut f=fields("prepare");f.insert(ROOT.into(),bad.into());assert!(validate(MODE,&f).is_err());
        }
        for key in [HASH_ARGUMENT,ADAPTER,"--generation"] {
            let mut f=fields("initialize");f.insert(key.into(),"PRIVATE_CANARY/?".into());
            assert_eq!(validate(MODE,&f).unwrap_err(),refuse());
        }
    }
}
