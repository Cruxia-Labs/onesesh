//! Pure finite start accounting. A binding is selected only by qualified policy
//! evidence; neither inspection JSON nor this module grants dispatch authority.
//! Writes join the attempt-consumption transition, never a separate transaction.
use crate::{execution as ex, *};

pub const PROFILE: &str = "existing_host_window_start_binding_v1";
const KIND: &str = "existing_host_window_starts";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binding {
    pub schema_version: u32,
    pub profile: String,
    pub generation: String,
    pub window_id: String,
    pub manifest_sha256: String,
    pub maximum_new_worker_starts: u32,
    pub valid_from_unix_seconds: u64,
    pub valid_until_unix_seconds: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Consumption {
    binding: Binding,
    // At most sixteen entries: preserve identity across scopes and policies.
    attempts: BTreeMap<String, String>,
}
impl Binding {
    pub fn validate(&self) -> Result<(), LabError> {
        validate_id(&self.generation)?;
        validate_id(&self.window_id)?;
        validate_digest(&self.manifest_sha256)?;
        if self.schema_version != 1 || self.profile != PROFILE
            || !(1..=16).contains(&self.maximum_new_worker_starts)
            || self.valid_from_unix_seconds == 0
            || self.valid_until_unix_seconds > i64::MAX as u64
            || self.valid_until_unix_seconds.checked_sub(self.valid_from_unix_seconds)
                .is_none_or(|duration| !(1..=86400).contains(&duration))
        { return Err(invalid("existing-host operating window binding differs")); }
        Ok(())
    }
    pub fn entity_key(&self) -> String { key(KIND, &self.window_id) }
    fn check_time(&self, generation: &str, observed_at: u64) -> Result<(), LabError> {
        self.validate()?;
        if self.generation != generation
            || !(self.valid_from_unix_seconds..self.valid_until_unix_seconds).contains(&observed_at)
        { return Err(conflict("existing-host start window expired or generation differs")); }
        Ok(())
    }
}
fn selected(c: &Envelope, r: &impl StateReader, b: &Binding)
    -> Result<Option<(Entity, Consumption)>, LabError>
{
    b.validate()?;
    let name = b.entity_key();
    require_precondition(c, &name)?;
    let row = read(r, &name)?;
    if c.preconditions[&name] != row.as_ref().map_or(0, |e| e.version) {
        return Err(conflict("existing-host start window version changed"));
    }
    row.map(|e| {
        let data: Consumption = parse_stored(&e.data)?;
        if e.kind != KIND || data.binding != *b
            || data.attempts.len() > b.maximum_new_worker_starts as usize
        { return Err(conflict("existing-host window identity or consumed bound differs")); }
        for (attempt, command) in &data.attempts { validate_id(attempt)?; validate_id(command)?; }
        Ok((e, data))
    }).transpose()
}
/// Existing identical windows are reused without resetting their consumed count.
/// Caller must append these writes to the qualified policy-enrollment transition.
pub(super) fn enroll(c: &Envelope, r: &impl StateReader, b: &Binding,
    generation: &str, observed_at: u64) -> Result<Vec<Entity>, LabError>
{
    if !matches!(c.command_type.as_str(),"authority.existing_host_enroll"|super::staged::ENROLL_COMMAND) {
        return Err(invalid("window enrollment outside existing-host policy enrollment"));
    }
    b.check_time(generation, observed_at)?;
    if selected(c, r, b)?.is_some() { return Ok(vec![]); }
    Ok(vec![created(KIND, &b.window_id, to_value(Consumption {
        binding: b.clone(), attempts: BTreeMap::new(),
    })?)])
}
// The enclosing execution transition has already validated the execution,
// ledger, capacity and ownership. Recheck this exact bounded attempt here;
// do not independently reconstruct or mutate its financial state.
fn attempt(r: &impl StateReader, id: &str) -> Result<(Entity, ex::AttemptData), LabError> {
    validate_id(id)?;
    let e = required(r, &key("attempt", id))?;
    let data: ex::AttemptData = parse_stored(&e.data)?;
    if e.kind != "attempt" || data.attempt_id != id { return Err(corrupt("window attempt identity differs")); }
    validate_id(&data.execution_id)?;
    Ok((e, data))
}
/// The proposed attempt write must represent this command's first consumption.
/// Collection, settlement and recovery never call this function or refund starts.
pub(super) fn consume(c: &Envelope, r: &impl StateReader, b: &Binding,
    generation: &str, observed_at: u64, proposed: &[Entity]) -> Result<Vec<Entity>, LabError>
{
    if c.command_type != "attempt.consume_start" {
        return Err(invalid("window consumption outside first start"));
    }
    b.check_time(generation, observed_at)?;
    let ex::Command::ConsumeStart(request) = ex::request(c)? else { unreachable!() };
    let (old_entity, old) = attempt(r, &request.attempt_id)?;
    require_precondition(c, &old_entity.key)?;
    if c.preconditions[&old_entity.key] != old_entity.version
        || old.status != ex::AttemptStatus::Dispatching
        || old.worker_id.as_deref() != Some(request.worker_id.as_str())
        || old.consumption_command_id.is_some()
    { return Err(conflict("window requires this worker's unconsumed attempt")); }
    let matching: Vec<_> = proposed.iter().filter(|e| e.key == old_entity.key).collect();
    if matching.len() != 1 { return Err(invalid("window requires one atomic attempt-consumption write")); }
    let mut next = old.clone();
    next.status = ex::AttemptStatus::StartConsumed;
    next.consumption_command_id = Some(c.command_id.clone());
    if matching[0] != &changed(old_entity, to_value(next)?)? {
        return Err(invalid("window attempt-consumption attribution differs"));
    }
    let (entity, mut data) = selected(c, r, b)?
        .ok_or_else(|| conflict("existing-host start window is not enrolled"))?;
    if data.attempts.contains_key(&request.attempt_id)
        || data.attempts.len() >= b.maximum_new_worker_starts as usize
    { return Err(conflict("existing-host operating window start bound exhausted or duplicate attempt")); }
    data.attempts.insert(request.attempt_id, c.command_id.clone());
    Ok(vec![changed(entity, to_value(data)?)?])
}

#[cfg(test)]
mod tests;
