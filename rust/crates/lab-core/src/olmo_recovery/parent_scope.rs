//! Rebind exactly one uncommitted parent scope after its closed December window.
//! An immutable envelope stays in the operator outbox even when Rust never commits it.
use crate::{olmo::{Role},olmo_path_window::Window,*};

const PRIOR_HEAD: &str="a8e419d45b9e5d5abc09c5af4a75e6c3452482689d03ba9dd2b1e79abcef985a";
const PRIOR_ENVELOPE: &str="9d890df6500413721b84c9e0b2a9629c3837c8ee56e96208cdbc258ea8136b4a";
const PRIOR_SCOPE: &str="olmo-scope-46b14c71963a8e39d5cbeb4aa2c32e43";
const PRIOR_SCOPE_SHA: &str="75f9a4cf5274b0ed26344f9f31803604176854d4241c3864eee9db02f0289c26";
const PRIOR_CLOSED: &str="340f13e79ce35b696da594ccb6ed9d7980ed52aa8a9196ec6d47b3f6c1792d76";
pub const PREVIOUS_CLOSE_COMMAND:&str="olmo-epoch-9df6f981e4bcee0ea37cd98460ad40776ff799caf3fb7e6691375080defbaf1e-close";

/// A selector for an already qualified window with a known stranded scope.
/// Only the common Window shape/verifier can establish new operating authority.
pub fn selected(w:&Window)->bool {
    w.schema=="olmo-corrected-gpu-window/2" && w.previous_sequence==1487
        && w.previous_control_version==290 && w.previous_head==PRIOR_CLOSED
        && w.plan_sha256==crate::olmo_path_operation::FOURTH_PLAN
}
pub fn command_id(w:&Window)->Result<String,LabError>{
    Ok(format!("olmo-epoch-{}-parent-scope",w.id()?))
}
/// None means historical/ordinary command rules apply. An enrolled replacement
/// accepts only the new command and the exact original payload/preconditions.
pub fn matches(w:&Window,role:Role,c:&Envelope)->Result<Option<bool>,LabError>{
    if role!=Role::Parent || c.command_type!="execution.scope_admit" || !selected(w){return Ok(None)}
    w.shape()?;
    Ok(Some(matches_original(w,c)?))
}
fn matches_original(w:&Window,c:&Envelope)->Result<bool,LabError>{
    if c.command_id!=command_id(w)? || c.payload["scope_id"]!=PRIOR_SCOPE || c.payload["scope_sha256"]!=PRIOR_SCOPE_SHA
        || c.preconditions.get("lab:control")!=Some(&291) { return Ok(false); }
    let mut original=c.clone();
    original.command_id=PRIOR_SCOPE.into();
    original.expected_head=Some(PRIOR_HEAD.into());
    original.preconditions.insert("lab:control".into(),289);
    Ok(request_hash(&original)?==PRIOR_ENVELOPE)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parent_failure::tests::fixture;

    fn prior_window()->Window { serde_json::from_slice(include_bytes!("window-1485.json")).unwrap() }
    fn original()->Envelope { serde_json::from_slice(include_bytes!("scope-1486.json")).unwrap() }
    fn proposed(prior:&Window)->Window {
        let mut w=prior.clone();
        w.previous_sequence=1487;
        w.previous_control_version=290;
        w.previous_head=PRIOR_CLOSED.to_owned();
        w
    }
    #[test]
    fn role_window_1485_is_selected_using_the_shared_wire_shape() {
        let w=prior_window(); let mut m=fixture();
        m.put(crate::olmo_path_window::KIND,&w.source_activation,json!(w));
        let saved=crate::olmo_path_window::current(&m).unwrap().unwrap();
        assert_eq!(w,saved); saved.shape().unwrap();
        let key=key(crate::olmo_path_window::KIND,&w.source_activation);
        let read=|m:&crate::parent_failure::tests::Mem| super::super::role_window_value(m,&w.source_activation,&m.rows[&key]);
        assert_eq!(read(&m).unwrap(),w.campaign);
        assert!(super::super::role_window_value(&m,"different",&m.rows[&key]).is_err());
        assert!(!selected(&w));
        assert_eq!(w.id().unwrap(),"9df6f981e4bcee0ea37cd98460ad40776ff799caf3fb7e6691375080defbaf1e");
        for field in ["authorized_window_sha256","management_sha256","ready_receipt_sha256","schema"] {
            let mut changed=json!(w);changed[field]=json!("9".repeat(64));
            m.put(crate::olmo_path_window::KIND,&w.source_activation,changed);
            assert!(read(&m).is_err(),"{field}");
        }
    }
    #[test]
    fn scope_reentry_binds_the_exact_1486_request_and_every_version() {
        let old=original();assert_eq!(request_hash(&old).unwrap(),PRIOR_ENVELOPE);
        let w=proposed(&prior_window());assert!(selected(&w));
        let mut c=old.clone(); c.command_id=command_id(&w).unwrap();c.expected_head=Some("8".repeat(64));
        c.preconditions.insert("lab:control".into(),291);
        assert!(matches_original(&w,&c).unwrap());
        assert!(!matches_original(&w,&old).unwrap());
        for (key,value) in c.preconditions.clone() {
            let mut bad=c.clone();bad.preconditions.insert(key.clone(),value+1);
            assert!(!matches_original(&w,&bad).unwrap(),"{key}");
        }
        let mut altered=c.clone();altered.payload["scope_sha256"]=json!("0".repeat(64));
        assert!(!matches_original(&w,&altered).unwrap());
        altered=c.clone();altered.command_id=old.command_id.clone();assert!(!matches_original(&w,&altered).unwrap());
        for role in [Role::Inspector,Role::Writer,Role::ReadUpdate2,Role::ReadUpdate3] {
            assert_eq!(matches(&w,role,&c).unwrap(),None);
        }
        assert_eq!(matches(&prior_window(),Role::Parent,&c).unwrap(),None);
    }
}
