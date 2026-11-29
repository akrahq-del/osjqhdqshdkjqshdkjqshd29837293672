//! Telegram Bot validator

use super::{Outcome, InvalidReason, UnknownReason, ValidatorContext};
use crate::validate::facts::TelegramBotFacts;
use crate::types::Secret;
use crate::errors::ValidationError;
use serde_json::Value;

pub async fn validate(
    secret: &Secret,
    ctx: &ValidatorContext,
) -> Result<Outcome<TelegramBotFacts>, ValidationError> {
    let token = &secret.value;
    let url = format!("https://api.telegram.org/bot{}/getMe", token);
    
    let resp = ctx.client
        .get(&url)
        .send()
        .await
        .map_err(|e| ValidationError::Network(e.to_string()))?;
    
    match resp.status().as_u16() {
        200 => {
            let json: Value = resp.json().await
                .map_err(|e| ValidationError::Parse(e.to_string()))?;
            
            if json["ok"].as_bool().unwrap_or(false) {
                let result = &json["result"];
                Ok(Outcome::Valid {
                    facts: TelegramBotFacts {
                        username: result["username"].as_str().unwrap_or("unknown").to_string(),
                        can_join_groups: result["can_join_groups"].as_bool().unwrap_or(false),
                        can_read_all_group_messages: result["can_read_all_group_messages"].as_bool().unwrap_or(false),
                        supports_inline_queries: result["supports_inline_queries"].as_bool().unwrap_or(false),
                    },
                    partial: false,
                })
            } else {
                Ok(Outcome::Invalid(InvalidReason::Unauthorized))
            }
        }
        401 | 404 => Ok(Outcome::Invalid(InvalidReason::Unauthorized)),
        403 => Ok(Outcome::Invalid(InvalidReason::Forbidden)),
        429 => Ok(Outcome::Unknown(UnknownReason::RateLimited)),
        code => Ok(Outcome::Unknown(UnknownReason::ProviderError(code))),
    }
}
