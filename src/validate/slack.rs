//! Slack validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::SlackFacts;
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<SlackFacts>, ValidationError> {
    let token = &secret.value;
    let url = "https://slack.com/api/auth.test";
    
    let resp = ctx.client
        .post(url)
        .header("Authorization", format!("Bearer {}", token))
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            if json["ok"].as_bool().unwrap_or(false) {
                Ok(Outcome::Valid {
                    facts: SlackFacts {
                        team: json["team"].as_str().unwrap_or("unknown").to_string(),
                        user: json["user"].as_str().unwrap_or("unknown").to_string(),
                        user_id: json["user_id"].as_str().unwrap_or("unknown").to_string(),
                        team_id: json["team_id"].as_str().unwrap_or("unknown").to_string(),
                        bot_id: json["bot_id"].as_str().map(|s| s.to_string()),
                    },
                    partial: false,
                })
            } else {
                Ok(Outcome::Invalid(InvalidReason::Unauthorized))
            }
        }
        401 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        429 => Ok(Outcome::Unknown(UnknownReason::RateLimited)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}
