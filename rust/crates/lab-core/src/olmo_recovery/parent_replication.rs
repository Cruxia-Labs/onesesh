//! Preserve the failed source execution and the uncommitted null-replication
//! request. Only the newly enrolled parent may submit the same scientific
//! specification as an explicit replication of the source execution.
use crate::{execution, olmo::Role, olmo_path_window::Window, *};

pub const CLOSED_SEQUENCE: u64 = 1490;
pub const CLOSED_HEAD: &str = "7741a16dec331b44d910c544c0e76f6567ecc8df6d642e9fa48c7e830e966e66";
pub const PRIOR_WINDOW: &str = "1b2575d6e3e6252f7edf2c5e54d0654064136464991beb665033d67a56282f47";
pub const SCOPE_RECEIPT: &str = "olmo-epoch-1b2575d6e3e6252f7edf2c5e54d0654064136464991beb665033d67a56282f47-parent-scope";
pub const PREVIOUS_CLOSE: &str = "olmo-epoch-1b2575d6e3e6252f7edf2c5e54d0654064136464991beb665033d67a56282f47-close";
pub const SCOPE_HEAD: &str = "0f2df2e7552eb10fba53438cedeb6b36c2f4a53b3fedc6aa91b5adfb414c4e0d";
pub const SOURCE_EXECUTION: &str = "exec_0957a908a8436c57d2e91590e3f2ac67";
const SOURCE_ATTEMPT: &str = "attempt_4950a85be885a54746bb40cd580786cc";
const SOURCE_INSTRUMENT: &str = "191a8eec75e14bc5f18c55743446e4affff88eee9145106394157dbc9fab17a7";
pub const EXECUTION: &str = "exec_46b14c71963a8e39d5cbeb4aa2c32e43";
pub const STALE_SUBMIT: &str = "exec_46b14c71963a8e39d5cbeb4aa2c32e43-submit";
pub const STALE_DIGEST: &str = "9ed97609bca29f7a591cc4527ec293a3062d63566598be92a17ad7d833560fbc";

pub fn selected(w: &Window) -> bool {
    w.previous_sequence == CLOSED_SEQUENCE && w.previous_head == CLOSED_HEAD &&
        w.previous_control_version == 292 && w.plan_sha256 == crate::olmo_path_operation::FOURTH_PLAN
}
pub fn command_id(w: &Window) -> Result<String, LabError> {
    Ok(format!("olmo-epoch-{}-parent-submit", w.id()?))
}
/// Enforce a closed derivative of the original 2,203-byte outbox envelope.
pub fn matches(w: &Window, role: Role, c: &Envelope) -> Result<Option<bool>, LabError> {
    if role != Role::Parent || c.command_type != "execution.submit" || !selected(w) {
        return Ok(None);
    }
    w.shape()?;
    Ok(Some(original_matches(w, c)?))
}
fn original_matches(w: &Window, c: &Envelope) -> Result<bool, LabError> {
    if c.command_id != command_id(w)? || c.expected_head.is_none() ||
        c.payload["replication_of"] != SOURCE_EXECUTION ||
        c.preconditions.get("lab:control") != Some(&(w.previous_control_version + 1)) {
        return Ok(false);
    }
    let mut old = c.clone();
    old.command_id = STALE_SUBMIT.to_owned();
    old.expected_head = Some(SCOPE_HEAD.to_owned());
    old.payload["replication_of"] = Value::Null;
    old.preconditions.insert("lab:control".to_owned(), 291);
    Ok(request_hash(&old)? == STALE_DIGEST)
}
pub fn verify_origin(r: &impl StateReader) -> Result<(), LabError> {
    let (_, source) = execution::execution(r, SOURCE_EXECUTION)?;
    let (_, attempt) = execution::attempt(r, SOURCE_ATTEMPT)?;
    if source.first_attempt_id != SOURCE_ATTEMPT || source.current_attempt_id != SOURCE_ATTEMPT ||
        attempt.execution_id != SOURCE_EXECUTION || attempt.status != execution::AttemptStatus::Failed ||
        source.replication_of.is_some() || source.specification_sha256 != crate::olmo::PARENT ||
        source.request_sha256 != crate::olmo::PARENT || source.instrument_sha256 != SOURCE_INSTRUMENT {
        return Err(conflict("The original OLMo parent no longer matches its retained failure"));
    }
    Ok(())
}
pub(crate) fn matches_liability(r: &impl StateReader, role: Role, run: &execution::ExecutionData) -> Result<bool, LabError> {
    if role == Role::Parent && run.execution_id == EXECUTION {
        if let Some(w) = crate::olmo_path_window::current(r)? {
            if selected(&w) {
                verify_origin(r)?;
                return Ok(run.replication_of.as_deref() == Some(SOURCE_EXECUTION));
            }
        }
    }
    Ok(run.replication_of.is_none())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn successor_requires_the_exact_former_envelope_and_failed_parent() {
        let original: Envelope = serde_json::from_slice(include_bytes!("submit-1489.json")).unwrap();
        assert_eq!(request_hash(&original).unwrap(), STALE_DIGEST);
        let mut window: Window = serde_json::from_slice(include_bytes!("window-1485.json")).unwrap();
        window.previous_sequence=CLOSED_SEQUENCE;
        window.previous_head=CLOSED_HEAD.to_owned();
        window.previous_control_version=292;
        assert!(selected(&window));
        assert!(window.shape().is_err());
        window.authorized_window_sha256=Some(crate::olmo_path_window::REPLICATION_OWNER.to_owned());
        window.shape().unwrap();
        assert!(!original_matches(&window,&original).unwrap());
        let mut successor = original.clone();
        successor.command_id=command_id(&window).unwrap();
        successor.expected_head=Some("b".repeat(64));
        successor.preconditions.insert("lab:control".to_owned(),293);
        successor.payload["replication_of"]=json!(SOURCE_EXECUTION);
        assert!(original_matches(&window,&successor).unwrap());
        for name in ["attempt_id","execution_id","instrument_sha256","specification_sha256","replication_of","scope_id"] {
            let mut changed=successor.clone(); changed.payload[name]=json!("foreign");
            assert!(!matches!(original_matches(&window,&changed), Ok(true)),"{name}");
        }
        for (key, version) in &successor.preconditions {
            let mut changed=successor.clone(); changed.preconditions.insert(key.clone(),version+1);
            assert!(!original_matches(&window,&changed).unwrap(),"{key}");
        }
    }
}
