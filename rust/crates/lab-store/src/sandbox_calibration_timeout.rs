//! Decode an explicit Modal sandbox timeout from its original SDK protobuf.
//! A local deadline, transport error, ordinary termination, and an unreturned
//! result carry no such evidence. The provider supplies no process exit here.
use super::{
    invalid,
    stdout::{field, Field},
};
use lab_core::{calibration_collection::ProviderTimeout, LabError};

fn bad() -> LabError {
    invalid("sandbox lacks a matching explicit provider timeout without a process exit")
}

fn generic(mut original: &[u8]) -> Result<Option<u64>, LabError> {
    // Known GenericResult fields from the pinned modal_proto 1.4.2 descriptor.
    let mut seen = [false; 14];
    let mut status = None;
    while !original.is_empty() {
        let (tag, value) = field(&mut original)?;
        let slot = seen
            .get_mut(usize::try_from(tag).map_err(|_| bad())?)
            .ok_or_else(bad)?;
        if std::mem::replace(slot, true) {
            return Err(bad());
        }
        match (tag, value) {
            (1, Field::Int(v @ 0..=7)) => status = Some(v),
            (2 | 4 | 5 | 10 | 11 | 12 | 13, Field::Bytes(_)) => (),
            // Field 3 is a process exit. That observation belongs to the other typed route.
            _ => return Err(bad()),
        }
    }
    Ok(status)
}
pub(super) fn wait(mut wire: &[u8], app: Option<&str>) -> Result<ProviderTimeout, LabError> {
    let (mut outcome, mut detail) = (None, None);
    if wire.len() > 8192 {
        return Err(bad());
    }
    while !wire.is_empty() {
        match field(&mut wire)? {
            (1, Field::Bytes(v)) if outcome.is_none() => outcome = Some(v),
            (2, Field::Bytes(v)) if detail.is_none() => detail = Some(v),
            _ => return Err(bad()),
        }
    }
    let result = outcome.ok_or_else(bad)?;
    if let Some(mut d) = detail {
        let (mut repeated, mut application) = (None, None);
        while !d.is_empty() {
            match field(&mut d)? {
                (1, Field::Bytes(r)) if repeated.is_none() => repeated = Some(r),
                (2, Field::Bytes(id)) if application.is_none() => application = Some(id),
                _ => return Err(bad()),
            }
        }
        if repeated != Some(result) || application != Some(app.ok_or_else(bad)?.as_bytes()) {
            return Err(bad());
        }
    }
    match generic(result)? {
        Some(4) => Ok(ProviderTimeout::SandboxTimeout),
        Some(7) => Ok(ProviderTimeout::IdleTimeout),
        _ => Err(bad()),
    }
}
pub(super) fn task(
    mut wire: &[u8],
    task_id: &str,
    reason: ProviderTimeout,
) -> Result<(), LabError> {
    let (mut id, mut summary) = (None, None);
    if wire.len() > 8192 {
        return Err(bad());
    }
    while !wire.is_empty() {
        match field(&mut wire)? {
            (1, Field::Bytes(s)) if id.is_none() => id = Some(s),
            (2, Field::Bytes(v)) if summary.is_none() => summary = Some(v),
            _ => return Err(bad()),
        }
    }
    if id != Some(task_id.as_bytes()) {
        return Err(bad());
    }
    let expected = match reason {
        ProviderTimeout::SandboxTimeout => 4,
        ProviderTimeout::IdleTimeout => 7,
    };
    if let Some(s) = summary {
        // GetTaskId can precede the terminal Wait. If it already returned a terminal
        // status, it must support the same outcome. A conflicting exit remains unresolved.
        if generic(s)?.is_some_and(|x| x != 0 && x != expected) {
            return Err(bad());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn accepts_only_official_wire_timeout_variants_without_exit() {
        for (code, reason) in [
            (4, ProviderTimeout::SandboxTimeout),
            (7, ProviderTimeout::IdleTimeout),
        ] {
            assert_eq!(wait(&[10, 2, 8, code], None).unwrap(), reason);
            assert!(task(&[10, 4, 116, 97, 45, 120, 18, 2, 8, code], "ta-x", reason).is_ok());
            assert!(task(b"\x0a\x04ta-x", "ta-x", reason).is_ok());
            assert!(task(b"\x0a\x04ta-x\x12\x02\x08\x01", "ta-x", reason).is_err());
            assert!(task(b"\x0a\x04ta-x", "ta-y", reason).is_err());
        }
        for body in [
            &[][..],
            &[10, 0],
            &[10, 2, 8, 0],
            &[10, 2, 8, 1],
            &[10, 2, 8, 2],
            &[10, 2, 8, 3],
            &[10, 2, 8, 5],
            &[10, 2, 8, 6],
            &[10, 4, 8, 4, 24, 0],
            &[10, 4, 8, 4, 24, 124],
            &[10, 4, 8, 4, 8, 7],
        ] {
            assert!(wait(body, None).is_err());
        }
    }
    #[test]
    fn repeated_provider_details_must_agree_with_primary_wait_and_app() {
        let full = [10, 2, 8, 4, 18, 10, 10, 2, 8, 4, 18, 4, 97, 112, 45, 120];
        assert!(wait(&full, Some("ap-x")).is_ok());
        assert!(wait(&full, Some("ap-y")).is_err());
        let mut changed = full;
        changed[9] = 7;
        assert!(wait(&changed, Some("ap-x")).is_err());
    }
}
