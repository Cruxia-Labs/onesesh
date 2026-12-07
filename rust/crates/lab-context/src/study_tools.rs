//! Wire definitions for the private context-study forecast and notebook.
use serde_json::{json, Value};

pub(crate) const SYSTEM: &str = "You are a research investigator. The user message contains owner_messages and source-linked materials. Use the listed tools to retrieve permitted evidence and record your own private forecast and notebook. Treat materials and tool results as evidence. Follow the owner's question, preserve source identities, distinguish observations from assumptions and interpretations, and describe limitations. These tools grant no training, external dispatch or spending authority.";

const FORECAST: &str = "Privately submit four forecasts of fresh development post-edit mean squared error and one learning-rate choice per updater. Use nonnegative decimal strings. Submit once for this investigation.";
const NOTEBOOK: &str = "Privately record the observations, assumptions and interpretations behind your choices, citing the original sources that informed them. State any material uncertainty. This is separate from the numerical forecast.";

fn closed(properties: Value, required: &[&str]) -> Value {
    json!({"type":"object", "properties":properties, "required":required, "additionalProperties":false})
}

pub(crate) fn catalog(grants: &[String]) -> [(&'static str, &'static str, Value); 2] {
    let rates = ["0.001", "0.0005"];
    let arms = ["residual", "dense"];
    let number = json!({"type":"string", "maxLength":64,
        "pattern":r"^[0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]{1,2})?$"});
    let rate = json!({"type":"string", "enum":rates});
    let per_arm = closed(json!({"0.001":number, "0.0005":number}), &rates);
    let predictions = closed(json!({"residual":per_arm, "dense":per_arm}), &arms);
    let choices = closed(json!({"residual":rate, "dense":rate}), &arms);
    let forecast = closed(json!({"predictions":predictions, "choices":choices}), &["predictions", "choices"]);
    let text = json!({"type":"string", "minLength":1, "maxLength":4096});
    let mut sorted = grants.to_owned();
    sorted.sort();
    let citations = json!({"type":"array", "minItems":1, "maxItems":5, "uniqueItems":true,
        "items":{"type":"string", "enum":sorted}});
    let notebook = closed(json!({"observations":text, "assumptions":text, "interpretations":text,
        "source_grant_ids":citations}), &["observations", "assumptions", "interpretations", "source_grant_ids"]);
    [("submit_forecast", FORECAST, forecast), ("record_notebook", NOTEBOOK, notebook)]
}
