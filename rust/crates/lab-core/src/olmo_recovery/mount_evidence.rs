use serde_json::Value;

const ASSET_MANIFEST: &[u8] = include_bytes!("mount_assets.json");

// A positive same-mount observation must come from each process that opened the file.
// Mount IDs belong to that process's mount namespace. A contradictory measurement
// is definitive even when a second measurement claims no crossing.
fn same_mount(view: &Value, directory: &mut Option<u64>) -> bool {
    let Some(v) = view.as_object() else {return false};
    if v.len()!=3 || !["dir","file","no_xdev"].iter().all(|k|v.contains_key(*k)) {return false}
    let id=|key:&str| -> Option<Option<u64>> {
        if v[key].is_null(){Some(None)} else {Some(Some(v[key].as_u64().filter(|x|*x>0 && *x < 1u64<<63)?))}
    };
    let (Some(d),Some(f),Some(probed))=(id("dir"),id("file"),v["no_xdev"].as_bool()) else {return false};
    let measured=match (d,f) { (Some(dir),Some(file))=>dir==file, _=>probed };
    if !measured{return false}
    if let Some(value)=d.or(f) {
        if directory.is_some_and(|p|p!=value){return false}
        *directory=Some(value);
    }
    true
}

pub(super) fn matches(out:&Value)->bool {
    let Ok(manifest)=serde_json::from_slice::<Value>(ASSET_MANIFEST) else{return false};
    let (Some(files),Some(actual),Some(checkpoint))=(manifest["files"].as_array(),out["model_mounts"].as_array(),out["checkpoint_write_errnos"].as_array()) else {return false};
    if files.len()!=7 || actual.len()!=files.len() || checkpoint.len()!=2 {return false}
    let (mut root_dir,mut worker_dir)=(None,None);
    for (expected,row) in files.iter().zip(actual){
        if row.as_object().is_none_or(|o|o.len()!=5) || row["path"]!=expected["path"] || row["sha256"]!=expected["sha256"]
            || row["write_errno"].as_i64()!=Some(13) || !same_mount(&row["root"],&mut root_dir)
            || !same_mount(&row["worker"],&mut worker_dir) {return false}
    }
    ["manifest","payload"].iter().all(|name|checkpoint.iter().filter(|r|r.as_object().is_some_and(|o|o.len()==2)
        && r["role"].as_str()==Some(*name) && r["errno"].as_i64()==Some(13)).count()==1)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    fn success()->Value {
        let assets:Value=serde_json::from_slice(ASSET_MANIFEST).unwrap();
        let rows:Vec<_>=assets["files"].as_array().unwrap().iter().map(|r|json!({"path":r["path"], "sha256":r["sha256"],
            "write_errno":13,"root":{"dir":9,"file":9,"no_xdev":false},"worker":{"dir":null,"file":null,"no_xdev":true}})).collect();
        json!({"model_mounts":rows,"checkpoint_write_errnos":[{"role":"manifest","errno":13},{"role":"payload","errno":13}]})
    }
    #[test]
    fn verifies_the_real_offline_worker_output(){
        let report:Value=serde_json::from_slice(include_bytes!("mount_report_fixture.json")).unwrap();
        assert!(matches(&report));
        assert!(super::super::identity::scientific_identity_matches(&report["worker_identity"]));
    }
    #[test]
    fn requires_the_seven_opened_files_and_two_independent_checkpoint_denials(){
        let ok=success(); assert!(matches(&ok));
        for (key,value) in [("sha256",json!("0".repeat(64))),("path",json!("extra")),("write_errno",json!(2)),
            ("root",json!({"dir":9,"file":10,"no_xdev":true})),("worker",json!({"dir":null,"file":null,"no_xdev":false})),
            ("root",json!({"dir":10,"file":10,"no_xdev":false}))] {
            let mut bad=ok.clone();bad["model_mounts"][2][key]=value;assert!(!matches(&bad),"{key}");
        }
        let mut bad=ok.clone();bad["checkpoint_write_errnos"][1]["role"]=json!("manifest");assert!(!matches(&bad));
        let mut bad=ok.clone();bad["checkpoint_write_errnos"][0]["errno"]=json!(30);assert!(!matches(&bad));
        let mut bad=ok.clone();bad["model_mounts"].as_array_mut().unwrap().swap(1,2);assert!(!matches(&bad));
        let mut partial=ok.clone();partial["model_mounts"][0]["worker"]=json!({"dir":null,"file":3,"no_xdev":true});
        partial["model_mounts"][1]["worker"]=json!({"dir":4,"file":null,"no_xdev":true});assert!(!matches(&partial));
        let mut bad=ok;bad["model_mounts"][4]["worker"]["dir"]=json!(0);assert!(!matches(&bad));
    }
}
