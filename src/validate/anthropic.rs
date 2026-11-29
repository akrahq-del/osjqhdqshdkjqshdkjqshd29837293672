//! Anthropic validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::AnthropicFacts;
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<AnthropicFacts>, ValidationError> {
    let api_key = &secret.value;
    let url = "https://api.anthropic.com/v1/models";
    
    let resp = ctx.client
        .get(url)
        .header("x-api-key", api_key)
        .header("anthropic-version", "2023-06-01")
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            let models = json["data"].as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(|item| item["id"].as_str().map(|s| s.to_string()))
                        .collect()
                })
                .unwrap_or_else(|| vec!["claude-3-opus-20240229".to_string()]);
            
            Ok(Outcome::Valid {
                facts: AnthropicFacts {
                    models,
                    workspace_id: None,
                },
                partial: false,
            })
        }
        401 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        429 => Ok(Outcome::Unknown(UnknownReason::RateLimited)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}
