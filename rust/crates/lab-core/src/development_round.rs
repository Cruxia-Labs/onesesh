//! Legacy investigations keep their original singleton. Subsequent accepted
//! comparison plans have a stable address within the same investigation.
use super::*;

pub struct Location {
    pub id: String,
    pub plan_sha256: Option<String>,
}

impl Location {
    pub fn legacy(inv: &str) -> Self {
        Self {
            id: inv.to_owned(),
            plan_sha256: None,
        }
    }

    pub fn round(inv: &str, plan: &str) -> Result<Self, LabError> {
        validate_id(inv)?;
        validate_digest(plan)?;
        let digest = Sha256::digest(canonical_bytes(&json!([
            "tiny_forecast_round_v1",
            inv,
            plan
        ]))?);
        Ok(Self {
            id: format!("{digest:x}"),
            plan_sha256: Some(plan.to_owned()),
        })
    }

    pub fn for_plan(reader: &impl StateReader, inv: &str, plan: &str) -> Result<Self, LabError> {
        if let Some(original) = read(reader, &key("investigation_prediction", inv))? {
            if original.version != 1 || original.data["investigation_id"] != inv {
                return Err(corrupt("legacy forecast owner or version differs"));
            }
            let original_plan = original.data["plan_sha256"]
                .as_str()
                .ok_or_else(|| corrupt("forecast plan missing"))?;
            validate_digest(original_plan)?;
            if original_plan != plan {
                return Self::round(inv, plan);
            }
        }
        Ok(Self::legacy(inv))
    }

    pub fn from_index(inv: &str, data: &Value) -> Result<Self, LabError> {
        match data.get("round_plan_sha256") {
            Some(value) => Self::round(
                inv,
                value
                    .as_str()
                    .ok_or_else(|| corrupt("invalid draw index plan"))?,
            ),
            None => Ok(Self::legacy(inv)),
        }
    }

    pub fn prediction_kind(&self) -> &'static str {
        if self.plan_sha256.is_some() {
            "round_prediction"
        } else {
            "investigation_prediction"
        }
    }

    pub fn draw_kind(&self) -> &'static str {
        if self.plan_sha256.is_some() {
            "round_draw"
        } else {
            "development_draw"
        }
    }

    pub fn prediction_key(&self) -> String {
        key(self.prediction_kind(), &self.id)
    }
    pub fn draw_key(&self) -> String {
        key(self.draw_kind(), &self.id)
    }

    pub fn index_data(&self, mut data: Value) -> Value {
        if let Some(plan) = &self.plan_sha256 {
            data["round_plan_sha256"] = json!(plan);
        }
        data
    }
}
