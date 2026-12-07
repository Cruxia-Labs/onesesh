//! Fixed first-turn OpenRouter pricing and text/client-function wire validation.
//! Prices are USD per million tokens. They do not establish an account charge.
use crate::{continuation, invalid, Result, MAX_REQUEST_BYTES};
use serde::{Deserialize, Deserializer};
use serde_json::{json, value::RawValue, Map, Value};
use std::collections::BTreeSet;

pub const PROFILE: &str = "kimi_first_turn_max_price_v1";

pub const SESSION_PROFILE: &str = "kimi_session_max_price_v1";

pub const WEB_OFF_SESSION_PROFILE: &str = "kimi_session_max_price_web_off_v2";

pub(crate) fn web_off() -> Value {
    json!([{"id":"web","enabled":false}])
}

fn disabled_web<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<bool, D::Error> {
    if Value::deserialize(d)? != web_off() {
        return Err(serde::de::Error::custom("expected one disabled web plugin"));
    }
    Ok(true)
}

pub(crate) fn max_price() -> Value {
    json!({"prompt": 0.5, "completion": 22})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    role: String,
    #[serde(rename = "content")]
    _content: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Function {
    name: String,
    #[serde(default, rename = "description")]
    _description: String,
    #[serde(rename = "parameters")]
    _parameters: Map<String, Value>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Tool {
    #[serde(rename = "type")]
    kind: String,
    function: Function,
}

fn client_functions<'de, D: Deserializer<'de>>(d: D) -> std::result::Result<(), D::Error> {
    let tools = Vec::<Tool>::deserialize(d)?;
    let mut names = BTreeSet::new();
    if !(1..=128).contains(&tools.len())
        || tools.iter().any(|tool| {
            let name = tool.function.name.as_bytes();
            tool.kind != "function"
                || !(1..=64).contains(&name.len())
                || !name
                    .iter()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
                || !names.insert(name)
        })
    {
        return Err(serde::de::Error::custom("invalid client functions"));
    }
    Ok(())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Caps<'a> {
    // Compare original numeric tokens; binary floats can round a higher cap
    // to the required number. String and alternate numeric encodings refuse.
    #[serde(borrow)]
    prompt: &'a RawValue,
    #[serde(borrow)]
    completion: &'a RawValue,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Preferences<'a> {
    only: Vec<String>,
    allow_fallbacks: bool,
    require_parameters: bool,
    data_collection: String,
    #[serde(borrow)]
    max_price: Caps<'a>,
}

impl Preferences<'_> {
    fn matches_cap(&self) -> bool {
        self.only == ["InferenceNet"] && !self.allow_fallbacks && self.require_parameters
            && self.data_collection == "deny"
            && self.max_price.prompt.get() == "0.5" && self.max_price.completion.get() == "22"
    }
}

pub(crate) fn has_exact_capped_preferences(provider: &RawValue) -> bool {
    serde_json::from_str::<Preferences<'_>>(provider.get()).is_ok_and(|p| p.matches_cap())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire<'a, M> {
    model: String,
    stream: bool,
    max_tokens: u32,
    messages: Vec<M>,
    #[serde(borrow)]
    provider: Preferences<'a>,
    #[serde(default, rename = "plugins", deserialize_with = "disabled_web")]
    web_off: bool,
    #[serde(default, deserialize_with = "client_functions", rename = "tools")]
    _tools: (),
}

/// Verify final prepared bytes under explicit selection of this codec. Callers
/// that require the legacy instrument must keep their own strict verifier.
pub fn validate_wire(bytes: &[u8]) -> Result<()> {
    maximum_completion_tokens(bytes).map(|_| ())
}

/// Return the ceiling from the validated original first-turn bytes, without
/// rounding price lexemes or trusting a caller's independent token count.
pub fn maximum_completion_tokens(bytes: &[u8]) -> Result<u32> {
    first_turn_tokens(bytes, false)
}

/// A session opening still has only system/user text. Its opt-out is optional
/// here because historical openings are verified against their original hash.
pub fn session_opening_tokens(bytes: &[u8]) -> Result<u32> {
    first_turn_tokens(bytes, true)
}

fn first_turn_tokens(bytes: &[u8], allow_web_off: bool) -> Result<u32> {
    continuation::checked(bytes, MAX_REQUEST_BYTES)?;
    let request: Wire<Message> =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid capped Kimi request"))?;
    if request.web_off && !allow_web_off { return Err(invalid("unexpected plugin field on legacy first turn")); }
    if !match request.messages.as_slice() {
        [user] => user.role == "user",
        [system, user] => system.role == "system" && user.role == "user",
        _ => false,
    } {
        return Err(invalid("capped Kimi requires first-turn text messages"));
    }
    terms(request)
}

fn terms<M>(request: Wire<M>) -> Result<u32> {
    let p = request.provider;
    if request.model != "moonshotai/kimi-k3"
        || request.stream
        || !(1..=65536).contains(&request.max_tokens)
        || !p.matches_cap()
    {
        return Err(invalid(
            "capped Kimi route, price or first-turn fields differ",
        ));
    }
    Ok(request.max_tokens)
}

/// Inspect exact prices and complete, ordered, text/client-tool histories.
pub fn maximum_session_completion_tokens(bytes: &[u8]) -> Result<u32> {
    session_terms(bytes).map(|(tokens, _)| tokens)
}

/// Compare the actual plugin selection with the investigator's retained context policy.
pub fn profiled_session_tokens(bytes: &[u8], require_web_off: bool) -> Result<u32> {
    let (tokens, disabled) = session_terms(bytes)?;
    if disabled != require_web_off {
        return Err(invalid("Kimi request plugin selection differs from context profile"));
    }
    Ok(tokens)
}

fn session_terms(bytes: &[u8]) -> Result<(u32, bool)> {
    continuation::checked(bytes, MAX_REQUEST_BYTES)?;
    let request: Wire<Box<RawValue>> =
        serde_json::from_slice(bytes).map_err(|_| invalid("invalid capped Kimi session request"))?;
    valid_session_history(&request.messages)?;
    let disabled = request.web_off;
    Ok((terms(request)?, disabled))
}

pub(crate) fn valid_session_history(history: &[Box<RawValue>]) -> Result<()> {
    let mut messages = history.iter().peekable();
    let first = messages.next().ok_or_else(|| invalid("missing initial Kimi input"))?;
    let first = serde_json::from_str::<Message>(first.get()).map_err(|_| invalid("invalid initial Kimi input"))?;
    if first.role == "system" {
        let user = messages.next().ok_or_else(|| invalid("missing Kimi user input"))?;
        require_text_user(user)?;
    } else if first.role != "user" {
        return Err(invalid("Kimi initial role"));
    }
    while let Some(assistant) = messages.next() {
        let calls = continuation::kimi_tool_ids(assistant.get().as_bytes())?;
        if calls.is_empty() {
            let owner_input = messages.next().ok_or_else(|| invalid("Kimi terminal answer has no new user input"))?;
            require_text_user(owner_input)?;
            continue;
        }
        for id in calls {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct OwnedResult { role: String, tool_call_id: String, #[serde(rename="content")] _content: String }
            let result = messages.next().ok_or_else(|| invalid("Kimi tool result missing"))?;
            let result: OwnedResult = serde_json::from_str(result.get()).map_err(|_| invalid("Kimi tool result shape"))?;
            if result.role != "tool" || result.tool_call_id != id {
                return Err(invalid("Kimi tool result differs from its call"));
            }
        }
        // Matched reports can accompany a completed batch in their own user message.
        if messages.peek().is_some_and(|next| require_text_user(next).is_ok()) {
            messages.next();
        }
    }
    Ok(())
}

fn require_text_user(message: &RawValue) -> Result<()> {
    let user: Message = serde_json::from_str(message.get()).map_err(|_| invalid("invalid Kimi user input"))?;
    if user.role != "user" { return Err(invalid("expected Kimi user input")); }
    Ok(())
}
